//! Companion helpers: push-box decrypt, speculative echo, offline drafts, TV focus, and stylus.

use crate::x25519::DeviceX25519Key;
use crate::{
    DpadDirection, EncryptedPushBox, MAX_PUSH_BOX_BYTES, MobileError, MobilePluginSlotView,
    MobilePluginSnapshot, PluginApprovalPrompt, PluginApprovalSurfacePlan, PluginSummaryDto,
    PushEventKind, StylusStroke, SurfaceKind, TvSafeArea, UiSlotTree,
};
use ed25519_dalek::{Signature, VerifyingKey};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use srx_kit::{
    AirgapSurfaceView, DEFAULT_REFRESH_MHZ, EffectIntent, FidelityProfile, GpuAdapterKind,
    HostCapabilitySnapshot, MeshBannerState, MorphPolicyEngine, MorphSliderState,
    OpticalFrontierSurfaceView, PowerSource, ProbeHealth, ProbeHealthMap, ProximitySurfaceView,
    RemoteKind, ThermalLevel, TierRange, sanitize_lane_b_display,
};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    EgressTier, IdempotencyKey, MAX_PUSH_BOX_TTL_NS, PUSH_V2_AEAD_INFO, PUSH_V2_SALT_DOMAIN,
    clear_event_signing_bytes_v2, push_box_aad, push_box_signing_bytes,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Hard upper bound for queued offline drafts per session.
pub const MAX_OFFLINE_DRAFTS: usize = 1_024;
/// Maximum byte length of one offline draft body (`64 KiB`).
pub const MAX_DRAFT_BODY_BYTES: usize = 64 * 1024;
/// Maximum total draft bytes stored in [`OfflineDraftQueue`] (`4 MiB`).
pub const MAX_TOTAL_DRAFT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum encrypted `SRXD` draft store blob accepted by [`OfflineDraftQueue::open_encrypted_drafts`].
pub const MAX_ENCRYPTED_DRAFT_STORE_BYTES: usize = MAX_TOTAL_DRAFT_BYTES + 256 * 1024;
/// Maximum tracked idempotency keys inside [`OfflineDraftQueue`].
pub const MAX_DRAFT_KEYS: usize = 4_096;
/// Maximum push-box IDs stored for replay checks in [`PushBoxDecryptor`].
pub const MAX_SEEN_PUSH_BOXES: usize = 4_096;
/// Maximum confirmed echo bytes stored in [`PredictiveTerminalState`].
pub const MAX_PREDICTIVE_CONFIRMED_BYTES: usize = 64 * 1024;
/// Maximum speculative echo bytes stored in [`PredictiveTerminalState`].
pub const MAX_PREDICTIVE_SPECULATIVE_BYTES: usize = 4 * 1024;
/// Maximum queued stylus strokes inside [`StylusQueue`].
pub const MAX_STYLUS_STROKES: usize = 4_096;
/// Maximum sample points accepted in one [`StylusStroke`].
pub const MAX_STYLUS_POINTS_PER_STROKE: usize = 4_096;
/// Maximum byte length accepted for a [`StylusStroke::doc_ref`].
pub const MAX_STYLUS_DOC_REF_BYTES: usize = 256;
/// Maximum plugin summaries retained inside [`MobilePluginState`].
pub const MAX_MOBILE_PLUGINS: usize = 64;
/// Maximum validated plugin UI slots retained inside [`MobilePluginState`].
pub const MAX_MOBILE_PLUGIN_SLOTS: usize = 32;
/// Maximum sanitized plain-text lines retained per [`MobilePluginSlotView`].
pub const MAX_MOBILE_SLOT_LINES: usize = 32;
/// Maximum compute-mesh peer badges retained inside [`MobilePostureState`].
pub const MAX_MOBILE_MESH_PEERS: usize = 32;

const DRAFT_STORE_MAGIC: &[u8; 4] = b"SRXD";
const DRAFT_STORE_VERSION: u8 = 1;
const DRAFT_STORE_INFO: &[u8] = b"srx.draft.v1";
const DRAFT_STORE_HEADER_LEN: usize = 4 + 1 + 16 + 12;

struct KeyLen(usize);

impl KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Decrypts `<= 2,600 B` E2E push boxes and tracks signed `Clear` dismissals (`VER-SURF-56`).
#[derive(Debug, Default)]
pub struct PushBoxDecryptor {
    dismissed_boxes: BTreeMap<[u8; 16], i64>,
    seen_boxes: BTreeMap<[u8; 16], i64>,
}

impl PushBoxDecryptor {
    /// Creates a push-box decryptor.
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_expired(&mut self, now_ns: i64) {
        self.seen_boxes.retain(|_, exp| *exp > now_ns);
        self.dismissed_boxes.retain(|_, exp| *exp > now_ns);
    }

    fn check_seen_capacity(&self, box_id: &[u8; 16]) -> Result<(), MobileError> {
        if !self.seen_boxes.contains_key(box_id) && self.seen_boxes.len() >= MAX_SEEN_PUSH_BOXES {
            return Err(MobileError::Codec("push replay table full".to_owned()));
        }
        Ok(())
    }

    fn check_dismissed_capacity(&self, box_id: &[u8; 16]) -> Result<(), MobileError> {
        if !self.dismissed_boxes.contains_key(box_id)
            && self.dismissed_boxes.len() >= MAX_SEEN_PUSH_BOXES
        {
            return Err(MobileError::Codec("push dismiss table full".to_owned()));
        }
        Ok(())
    }

    fn decode_plaintext(plain: &[u8]) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        let Some((&kind_byte, payload)) = plain.split_first() else {
            return Err(MobileError::Codec("empty push box plaintext".to_owned()));
        };
        let kind = match kind_byte {
            1 => PushEventKind::Permission,
            2 => PushEventKind::Form,
            3 => PushEventKind::Turn,
            4 => PushEventKind::Plugin,
            5 => PushEventKind::Clear,
            6 => PushEventKind::IdentitySync,
            _ => return Err(MobileError::Codec("unknown PushEventKind".to_owned())),
        };
        Ok((kind, payload.to_vec()))
    }

    /// Decodes and validates a `PushEventKind::IdentitySync` (`6`) wakeup pointer payload.
    pub fn decode_identity_sync_wakeup(payload: &[u8]) -> Result<String, MobileError> {
        const MAX_WAKEUP_BYTES: usize = 512;
        if payload.is_empty() {
            return Err(MobileError::Codec(
                "identity sync wakeup payload is empty".to_owned(),
            ));
        }
        if payload.len() > MAX_WAKEUP_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: payload.len(),
            });
        }
        let text = std::str::from_utf8(payload)
            .map_err(|_| MobileError::Codec("identity sync wakeup must be UTF-8".to_owned()))?;
        if text.trim().is_empty() {
            return Err(MobileError::Codec(
                "identity sync wakeup payload is empty".to_owned(),
            ));
        }
        const SENSITIVE_WAKEUP_MARKERS: [&str; 3] = ["srx-rk1-", "srx-pqc-sk1:", "srx-pqc-wrap1:"];
        let lower_raw = text.to_ascii_lowercase();
        let cleaned: String = text
            .chars()
            .filter(|c| !c.is_control() && !crate::security::is_bidi_or_invisible_control(*c))
            .collect();
        let lower_cleaned = cleaned.to_ascii_lowercase();
        if SENSITIVE_WAKEUP_MARKERS
            .iter()
            .any(|m| lower_raw.contains(m) || lower_cleaned.contains(m))
        {
            return Err(MobileError::Codec(
                "identity sync wakeup must not contain recovery or PQC key material".to_owned(),
            ));
        }
        let matcher = srx_policy::LinearSecretMatcher::new();
        if matches!(
            matcher.scan(text.as_bytes()),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            return Err(MobileError::Codec(
                "identity sync wakeup must not contain secret material".to_owned(),
            ));
        }
        if text
            .chars()
            .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec(
                "identity sync wakeup contains unsafe control characters".to_owned(),
            ));
        }
        Ok(text.to_owned())
    }

    /// Decodes and validates a `PushEventKind::Plugin` (`4`) approval card payload (`FF-169`).
    pub fn decode_plugin_approval_payload(
        payload: &[u8],
    ) -> Result<srx_proto::PluginPushApprovalCard, MobileError> {
        if payload.len() > srx_proto::MAX_PLUGIN_PUSH_PAYLOAD_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: payload.len(),
            });
        }
        srx_proto::decode_plugin_push_payload(payload)
            .map_err(|e| MobileError::Codec(e.to_string()))
    }

    /// Verifies sender and device binding, TTL, replay uniqueness, and signature before decryption.
    pub fn decrypt_verified(
        &mut self,
        push_box: &EncryptedPushBox,
        aead_key: &[u8; 32],
        expected_sender_node_id: &[u8; 32],
        expected_device_id: [u8; 16],
        now_ns: i64,
    ) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        self.prune_expired(now_ns);
        if &push_box.sender_node_id != expected_sender_node_id
            || push_box.device_id != expected_device_id
        {
            return Err(MobileError::InvalidSignature);
        }
        if push_box.expires_ns <= now_ns
            || push_box.expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }
        if self.seen_boxes.contains_key(&push_box.box_id)
            || self.dismissed_boxes.contains_key(&push_box.box_id)
        {
            return Err(MobileError::NonceReplayed);
        }
        self.check_seen_capacity(&push_box.box_id)?;
        let out = self.decrypt(push_box, aead_key)?;
        self.seen_boxes.insert(push_box.box_id, push_box.expires_ns);
        Ok(out)
    }

    /// Verifies signature and decrypts one legacy `v1` [`EncryptedPushBox`] (`ChaCha20-Poly1305`).
    /// Legacy `v1` `PushEventKind::Clear` is self-referencing and dismisses `push_box.box_id`.
    pub fn decrypt(
        &mut self,
        push_box: &EncryptedPushBox,
        aead_key: &[u8; 32],
    ) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        if push_box.version != 1
            || push_box.sender_ephemeral_x25519 != [0u8; 32]
            || push_box.sender_node_id == [0u8; 32]
            || push_box.device_id == [0u8; 16]
            || aead_key == &[0u8; 32]
            || push_box.box_id == [0u8; 16]
            || push_box.nonce == [0u8; 12]
        {
            return Err(MobileError::InvalidSignature);
        }
        if self.dismissed_boxes.contains_key(&push_box.box_id) {
            return Err(MobileError::NonceReplayed);
        }
        let encoded =
            postcard::to_allocvec(push_box).map_err(|e| MobileError::Codec(e.to_string()))?;
        if encoded.len() > MAX_PUSH_BOX_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: encoded.len(),
            });
        }

        let aad = push_box_aad(push_box);
        let signed = push_box_signing_bytes(push_box);

        let pk = VerifyingKey::from_bytes(&push_box.sender_node_id)
            .map_err(|_| MobileError::InvalidSignature)?;
        if pk.is_weak() {
            return Err(MobileError::InvalidSignature);
        }
        let sig = Signature::from_bytes(&push_box.ed25519_sig);
        pk.verify_strict(&signed, &sig)
            .map_err(|_| MobileError::InvalidSignature)?;

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, aead_key)
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(push_box.ciphertext.clone());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(push_box.nonce),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| MobileError::InvalidSignature)?;

        let (kind, out_payload) = Self::decode_plaintext(plain)?;
        if kind == PushEventKind::Clear {
            self.check_dismissed_capacity(&push_box.box_id)?;
            self.dismissed_boxes
                .entry(push_box.box_id)
                .and_modify(|e| *e = (*e).max(push_box.expires_ns))
                .or_insert(push_box.expires_ns);
        }
        Ok((kind, out_payload))
    }

    /// Verifies and decrypts one `v2` X25519 + HKDF-SHA256 [`EncryptedPushBox`].
    pub fn decrypt_x25519(
        &mut self,
        push_box: &EncryptedPushBox,
        device_key: &dyn DeviceX25519Key,
        expected_sender_node_id: &[u8; 32],
        expected_device_id: [u8; 16],
        now_ns: i64,
    ) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        if push_box.version != 2
            || push_box.sender_ephemeral_x25519 == [0u8; 32]
            || push_box.sender_node_id == [0u8; 32]
            || push_box.device_id == [0u8; 16]
            || push_box.box_id == [0u8; 16]
            || push_box.nonce == [0u8; 12]
        {
            return Err(MobileError::InvalidSignature);
        }
        let encoded =
            postcard::to_allocvec(push_box).map_err(|e| MobileError::Codec(e.to_string()))?;
        if encoded.len() > MAX_PUSH_BOX_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: encoded.len(),
            });
        }
        if &push_box.sender_node_id != expected_sender_node_id
            || push_box.device_id != expected_device_id
        {
            return Err(MobileError::InvalidSignature);
        }
        if push_box.expires_ns <= now_ns
            || push_box.expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }

        self.prune_expired(now_ns);
        if self.seen_boxes.contains_key(&push_box.box_id)
            || self.dismissed_boxes.contains_key(&push_box.box_id)
        {
            return Err(MobileError::NonceReplayed);
        }
        self.check_seen_capacity(&push_box.box_id)?;

        let aad = push_box_aad(push_box);
        let signed = push_box_signing_bytes(push_box);
        let pk = VerifyingKey::from_bytes(&push_box.sender_node_id)
            .map_err(|_| MobileError::InvalidSignature)?;
        if pk.is_weak() {
            return Err(MobileError::InvalidSignature);
        }
        let sig = Signature::from_bytes(&push_box.ed25519_sig);
        pk.verify_strict(&signed, &sig)
            .map_err(|_| MobileError::InvalidSignature)?;

        let shared_secret = device_key.agree_x25519(&push_box.sender_ephemeral_x25519)?;
        let mut salt_input = Zeroizing::new(Vec::with_capacity(
            PUSH_V2_SALT_DOMAIN.len() + 32 + 16 + 32 + 16 + 12,
        ));
        salt_input.extend_from_slice(PUSH_V2_SALT_DOMAIN);
        salt_input.extend_from_slice(&push_box.sender_node_id);
        salt_input.extend_from_slice(&push_box.device_id);
        salt_input.extend_from_slice(&push_box.sender_ephemeral_x25519);
        salt_input.extend_from_slice(&push_box.box_id);
        salt_input.extend_from_slice(&push_box.nonce);

        let salt = Salt::new(HKDF_SHA256, salt_input.as_slice());
        let prk = salt.extract(shared_secret.as_ref());
        let mut aead_key = Zeroizing::new([0u8; 32]);
        let okm = prk
            .expand(&[PUSH_V2_AEAD_INFO], KeyLen(32))
            .map_err(|_| MobileError::InvalidSignature)?;
        okm.fill(aead_key.as_mut())
            .map_err(|_| MobileError::InvalidSignature)?;

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, aead_key.as_ref())
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(push_box.ciphertext.clone());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(push_box.nonce),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| MobileError::InvalidSignature)?;

        let (kind, out_payload) = Self::decode_plaintext(plain)?;
        if kind == PushEventKind::Clear {
            let target_box_id: [u8; 16] = out_payload
                .as_slice()
                .try_into()
                .map_err(|_| MobileError::Codec("clear payload must be 16 bytes".to_owned()))?;
            if target_box_id == [0u8; 16] {
                return Err(MobileError::InvalidSignature);
            }
            self.check_dismissed_capacity(&target_box_id)?;
            self.dismissed_boxes
                .entry(target_box_id)
                .and_modify(|e| *e = (*e).max(push_box.expires_ns))
                .or_insert(push_box.expires_ns);
        }
        self.seen_boxes.insert(push_box.box_id, push_box.expires_ns);
        Ok((kind, out_payload))
    }

    /// Applies a `v2` signed `Clear` event bound to sender and expiry.
    pub fn apply_signed_clear(
        &mut self,
        box_id: [u8; 16],
        sender_node_id: &[u8; 32],
        expected_sender_node_id: &[u8; 32],
        expires_ns: i64,
        sender_sig: &[u8; 64],
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if box_id == [0u8; 16]
            || sender_node_id == &[0u8; 32]
            || sender_node_id != expected_sender_node_id
        {
            return Err(MobileError::InvalidSignature);
        }
        if expires_ns <= now_ns || expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS {
            return Err(MobileError::PairingExpired);
        }
        let pk =
            VerifyingKey::from_bytes(sender_node_id).map_err(|_| MobileError::InvalidSignature)?;
        if pk.is_weak() {
            return Err(MobileError::InvalidSignature);
        }
        let sig = Signature::from_bytes(sender_sig);
        let msg = clear_event_signing_bytes_v2(&box_id, sender_node_id, expires_ns);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| MobileError::InvalidSignature)?;
        self.prune_expired(now_ns);
        self.check_dismissed_capacity(&box_id)?;
        self.dismissed_boxes
            .entry(box_id)
            .and_modify(|e| *e = (*e).max(expires_ns))
            .or_insert(expires_ns);
        Ok(())
    }

    /// Clears all replay and dismissal state on suspension or logout.
    pub fn clear_sensitive(&mut self) {
        self.seen_boxes.clear();
        self.dismissed_boxes.clear();
    }

    /// Returns `true` when a signed `Clear` event dismissed `box_id`.
    pub fn is_dismissed(&self, box_id: &[u8; 16]) -> bool {
        self.dismissed_boxes.contains_key(box_id)
    }
}

/// Predictive terminal echo buffer with sticky modifier latches (`VER-SURF-56`).
#[derive(Clone, Debug, Default)]
pub struct PredictiveTerminalState {
    pub confirmed: String,
    pub speculative: String,
    pub echo_suppressed: bool,
    pub ctrl_latched: bool,
    pub alt_latched: bool,
    pub meta_latched: bool,
    pub cursor: srx_kit::TerminalCursorTracker,
}

impl Drop for PredictiveTerminalState {
    fn drop(&mut self) {
        self.confirmed.zeroize();
        self.speculative.zeroize();
    }
}

impl PredictiveTerminalState {
    /// Projects confirmed/speculative terminal echo onto a [`crate::widgets::MobileTerminalPaneView`].
    #[must_use]
    pub fn terminal_pane_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTerminalPaneView {
        let mut model = srx_kit::TerminalPaneModel::new(1, "Predictive Terminal");
        if !self.confirmed.is_empty() {
            model.push_line(srx_kit::TerminalLine::new(
                1,
                srx_kit::TerminalLineKind::Output,
                &self.confirmed,
            ));
        }
        if !self.speculative.is_empty() && !self.echo_suppressed {
            model.push_line(srx_kit::TerminalLine::new(
                2,
                srx_kit::TerminalLineKind::Command,
                &self.speculative,
            ));
        }
        crate::widgets::MobileTerminalPaneView::from_model(
            "predictive-terminal-pane",
            &model,
            max_rows,
            form,
        )
    }

    /// Appends speculative echo bytes up to [`MAX_PREDICTIVE_SPECULATIVE_BYTES`].
    pub fn push_speculative(&mut self, text: &str) {
        if self.echo_suppressed {
            return;
        }
        let remaining = MAX_PREDICTIVE_SPECULATIVE_BYTES.saturating_sub(self.speculative.len());
        if remaining == 0 {
            return;
        }
        let mut end = remaining.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        self.speculative.push_str(&text[..end]);
    }

    /// Reconciles daemon echo bytes. Keeps the speculative suffix on match and limits history.
    pub fn reconcile_daemon_echo(&mut self, daemon_text: &str) -> bool {
        let append_slice = if daemon_text.len() > MAX_PREDICTIVE_CONFIRMED_BYTES {
            self.confirmed.clear();
            let mut start = daemon_text.len() - MAX_PREDICTIVE_CONFIRMED_BYTES;
            while start < daemon_text.len() && !daemon_text.is_char_boundary(start) {
                start += 1;
            }
            &daemon_text[start..]
        } else {
            daemon_text
        };
        self.confirmed.push_str(append_slice);
        if self.confirmed.len() > MAX_PREDICTIVE_CONFIRMED_BYTES {
            let mut cut = self.confirmed.len() - MAX_PREDICTIVE_CONFIRMED_BYTES;
            while cut < self.confirmed.len() && !self.confirmed.is_char_boundary(cut) {
                cut += 1;
            }
            self.confirmed.drain(..cut);
        }
        if let Some(rest) = self.speculative.strip_prefix(daemon_text) {
            let remaining = rest.to_owned();
            self.speculative.zeroize();
            self.speculative = remaining;
            true
        } else {
            self.speculative.zeroize();
            self.speculative.clear();
            false
        }
    }

    /// Consumes sticky modifier latches after the caller emits one chord.
    pub fn consume_latches(&mut self) -> (bool, bool, bool) {
        let out = (self.ctrl_latched, self.alt_latched, self.meta_latched);
        self.ctrl_latched = false;
        self.alt_latched = false;
        self.meta_latched = false;
        out
    }

    /// Applies a `CMD_SESSION_READ_V2` response, zeroizing buffers on cursor reset.
    pub fn apply_session_read_v2(
        &mut self,
        resp: &srx_proto::SessionReadV2Resp,
    ) -> srx_kit::CursorUpdate {
        let update = self.cursor.apply(resp);
        match update {
            srx_kit::CursorUpdate::Reset(_) => {
                self.confirmed.zeroize();
                self.confirmed.clear();
                self.speculative.zeroize();
                self.speculative.clear();
                if !resp.data_utf8.is_empty() {
                    let _ = self.reconcile_daemon_echo(&resp.data_utf8);
                }
            }
            srx_kit::CursorUpdate::Append => {
                let _ = self.reconcile_daemon_echo(&resp.data_utf8);
            }
            srx_kit::CursorUpdate::StateChange | srx_kit::CursorUpdate::Idle => {}
        }
        update
    }
}

/// One queued offline outbound draft.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineDraft {
    pub idempotency_key: IdempotencyKey,
    pub body: String,
    pub requires_approval: bool,
    #[serde(default)]
    pub target_vault_id: Option<[u8; 32]>,
    #[serde(default)]
    pub target_rel_path: Option<String>,
    #[serde(default)]
    pub capture_utc_date: Option<String>,
}

impl OfflineDraft {
    /// Projects this offline draft body onto a [`crate::widgets::MobileTextFieldView`] snapshot.
    #[must_use]
    pub fn text_field_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTextFieldView {
        let mut model = srx_kit::TextFieldModel::new(1, "Offline Draft", "Write note...", 4096);
        let _ = model.insert_str(&self.body);
        crate::widgets::MobileTextFieldView::from_model("offline-draft", &model, form)
    }

    /// Projects this offline draft body onto a [`crate::widgets::MobileTextAreaView`] snapshot.
    #[must_use]
    pub fn text_area_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTextAreaView {
        let model =
            srx_kit::TextAreaModel::new(1, "Offline Draft", "Write note...").with_text(&self.body);
        crate::widgets::MobileTextAreaView::from_model("offline-draft-area", &model, max_rows, form)
    }

    /// Projects this offline draft attachment path onto a [`crate::widgets::MobileFileDropZoneView`].
    #[must_use]
    pub fn file_drop_zone_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileFileDropZoneView {
        let mut model = srx_kit::FileDropZoneModel::new(1, "Draft Attachments");
        if let Some(path) = self.target_rel_path.as_deref() {
            let file_name = path.rsplit('/').next().unwrap_or(path);
            let _ = model.try_add_file(1, file_name, self.body.len() as u64);
        }
        crate::widgets::MobileFileDropZoneView::from_model("offline-draft-drop-zone", &model, form)
    }

    /// Projects this offline draft metadata onto a [`crate::widgets::MobileJsonTreeInspectorView`].
    #[must_use]
    pub fn metadata_json_tree_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileJsonTreeInspectorView {
        let mut nodes = vec![
            srx_kit::JsonTreeNode::container(
                1,
                None,
                0,
                "draft",
                srx_kit::JsonValueKind::Object,
                true,
            ),
            srx_kit::JsonTreeNode::leaf(
                2,
                Some(0),
                1,
                "bytes",
                srx_kit::JsonValueKind::Number,
                self.body.len().to_string(),
            ),
        ];
        if let Some(path) = self.target_rel_path.as_deref() {
            nodes.push(srx_kit::JsonTreeNode::leaf(
                3,
                Some(0),
                1,
                "path",
                srx_kit::JsonValueKind::String,
                path,
            ));
        }
        let model = srx_kit::JsonTreeInspectorModel::new(1, "Draft Metadata", nodes);
        crate::widgets::MobileJsonTreeInspectorView::from_model(
            "offline-draft-json-tree",
            &model,
            max_rows,
            form,
        )
    }
}

impl Drop for OfflineDraft {
    fn drop(&mut self) {
        self.body.zeroize();
        if let Some(p) = self.target_rel_path.as_mut() {
            p.zeroize();
        }
        if let Some(d) = self.capture_utc_date.as_mut() {
            d.zeroize();
        }
    }
}

fn strip_obfuscation(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let mut scan = chars.clone();
                    let _ = scan.next();
                    let mut matched = false;
                    for c in scan.by_ref() {
                        if ('\x30'..='\x3f').contains(&c) || ('\x20'..='\x2f').contains(&c) {
                            continue;
                        }
                        if ('\x40'..='\x7e').contains(&c) {
                            matched = true;
                        }
                        break;
                    }
                    if matched {
                        chars = scan;
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let mut scan = chars.clone();
                    let _ = scan.next();
                    let mut prev_esc = false;
                    let mut terminated = false;
                    for c in scan.by_ref() {
                        if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                            terminated = true;
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                    if terminated {
                        chars = scan;
                    }
                }
                _ => {}
            }
            continue;
        }
        if srx_proto::is_invisible_format(ch)
            || ('\u{0080}'..='\u{009F}').contains(&ch)
            || ('\u{FE00}'..='\u{FE0F}').contains(&ch)
            || ch == '\0'
            || ((ch.is_control() || ch.is_whitespace()) && !matches!(ch, ' ' | '\t' | '\n'))
        {
            continue;
        }
        out.push(ch);
    }
    out
}

fn draft_payload_digest(body: &str, requires_approval: bool) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.draft-key.v1");
    hasher.update([u8::from(requires_approval)]);
    hasher.update((body.len() as u64).to_le_bytes());
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Idempotent FIFO queue for offline drafts with secret checks (`VER-SURF-56`).
#[derive(Debug, Default)]
pub struct OfflineDraftQueue {
    queue: VecDeque<OfflineDraft>,
    total_bytes: usize,
    seen_keys: BTreeMap<[u8; 16], [u8; 32]>,
    replayed_keys: BTreeSet<[u8; 16]>,
    secrets: LinearSecretMatcher,
}

impl Drop for OfflineDraftQueue {
    fn drop(&mut self) {
        self.clear();
    }
}

impl OfflineDraftQueue {
    /// Creates an empty draft queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of queued offline drafts.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` when no offline drafts are queued.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Checks raw and stripped draft text for secrets, then enqueues the draft (`K-INV-12`).
    pub fn enqueue(
        &mut self,
        idempotency_key: IdempotencyKey,
        body: impl Into<String>,
        requires_approval: bool,
    ) -> Result<usize, MobileError> {
        let mut body = body.into();
        if idempotency_key.0 == [0u8; 16] {
            body.zeroize();
            return Err(MobileError::InvalidSignature);
        }
        if body.len() > MAX_DRAFT_BODY_BYTES {
            let bytes = body.len();
            body.zeroize();
            return Err(MobileError::DraftTooLarge {
                bytes,
                max_bytes: MAX_DRAFT_BODY_BYTES,
            });
        }
        let mut stripped = strip_obfuscation(&body);
        let has_secret = matches!(
            self.secrets.scan(body.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || matches!(
            self.secrets.scan(stripped.as_bytes()),
            ScrubStatus::SecretFound { .. }
        );
        stripped.zeroize();
        if has_secret {
            body.zeroize();
            return Err(MobileError::SecretBlocked);
        }
        let digest = draft_payload_digest(&body, requires_approval);
        if let Some(prev) = self.seen_keys.get(&idempotency_key.0) {
            body.zeroize();
            if bool::from(prev.ct_eq(&digest)) {
                return Ok(self.queue.len());
            }
            return Err(MobileError::NonceReplayed);
        }
        if self.queue.len() >= MAX_OFFLINE_DRAFTS || self.seen_keys.len() >= MAX_DRAFT_KEYS {
            body.zeroize();
            return Err(MobileError::Codec("offline draft queue full".to_owned()));
        }
        if self.total_bytes.saturating_add(body.len()) > MAX_TOTAL_DRAFT_BYTES {
            body.zeroize();
            return Err(MobileError::Codec(
                "offline draft byte cap reached".to_owned(),
            ));
        }
        self.seen_keys.insert(idempotency_key.0, digest);
        self.total_bytes = self.total_bytes.saturating_add(body.len());
        self.queue.push_back(OfflineDraft {
            idempotency_key,
            body,
            requires_approval,
            target_vault_id: None,
            target_rel_path: None,
            capture_utc_date: None,
        });
        Ok(self.queue.len())
    }

    /// Validates an optional vault target path, vault ID, UTC date, scrubs secrets, and enqueues an outliner draft.
    pub fn enqueue_outliner(
        &mut self,
        idempotency_key: IdempotencyKey,
        body: impl Into<String>,
        requires_approval: bool,
        target_vault_id: Option<[u8; 32]>,
        target_rel_path: Option<String>,
        capture_utc_date: Option<String>,
    ) -> Result<usize, MobileError> {
        if target_vault_id == Some([0u8; 32]) {
            return Err(MobileError::Codec(
                "target_vault_id must not be all zeroes".to_owned(),
            ));
        }
        if let Some(rel) = target_rel_path.as_deref()
            && !srx_policy::is_safe_vault_rel_path(rel)
        {
            return Err(MobileError::Codec(format!(
                "unsafe vault target path: {rel}"
            )));
        }
        if let Some(date) = capture_utc_date.as_deref()
            && !validate_capture_utc_date(date)
        {
            return Err(MobileError::Codec(format!(
                "invalid capture_utc_date: {date}"
            )));
        }
        let count = self.enqueue(idempotency_key, body, requires_approval)?;
        if let Some(back) = self.queue.back_mut()
            && back.idempotency_key == idempotency_key
        {
            back.target_vault_id = target_vault_id;
            back.target_rel_path = target_rel_path;
            back.capture_utc_date = capture_utc_date;
        }
        Ok(count)
    }

    /// Replays queued drafts once in FIFO order. Does not auto-approve mutations.
    pub fn replay_once(&mut self) -> Vec<OfflineDraft> {
        let mut out = Vec::new();
        while self.replayed_keys.len() < MAX_DRAFT_KEYS {
            let Some(draft) = self.queue.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(draft.body.len());
            if self.replayed_keys.insert(draft.idempotency_key.0) {
                out.push(draft);
            }
        }
        out
    }

    /// Encrypts queued drafts with HKDF-SHA256 and ChaCha20-Poly1305 (`SRXD` format).
    pub fn seal_encrypted_drafts(&self, key_material: &[u8; 32]) -> Result<Vec<u8>, MobileError> {
        if key_material == &[0u8; 32] {
            return Err(MobileError::InvalidSignature);
        }
        let rng = SystemRandom::new();
        let mut salt_bytes = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut salt_bytes)
            .map_err(|_| MobileError::InvalidSignature)?;
        rng.fill(&mut nonce_bytes)
            .map_err(|_| MobileError::InvalidSignature)?;

        let salt = Salt::new(HKDF_SHA256, &salt_bytes);
        let prk = salt.extract(key_material);
        let mut subkey = Zeroizing::new([0u8; 32]);
        prk.expand(&[DRAFT_STORE_INFO], KeyLen(32))
            .map_err(|_| MobileError::InvalidSignature)?
            .fill(subkey.as_mut())
            .map_err(|_| MobileError::InvalidSignature)?;

        let drafts: Vec<&OfflineDraft> = self.queue.iter().collect();
        let mut plaintext = Zeroizing::new(
            postcard::to_allocvec(&drafts).map_err(|e| MobileError::Codec(e.to_string()))?,
        );

        let mut header = [0u8; DRAFT_STORE_HEADER_LEN];
        header[0..4].copy_from_slice(DRAFT_STORE_MAGIC);
        header[4] = DRAFT_STORE_VERSION;
        header[5..21].copy_from_slice(&salt_bytes);
        header[21..33].copy_from_slice(&nonce_bytes);

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, subkey.as_ref())
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&header),
            &mut *plaintext,
        )
        .map_err(|_| MobileError::InvalidSignature)?;

        let mut out = Vec::with_capacity(DRAFT_STORE_HEADER_LEN + plaintext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&plaintext);
        Ok(out)
    }

    /// Decrypts `SRXD` draft storage, re-scans every draft for secrets, and preserves approval flags.
    pub fn open_encrypted_drafts(
        &mut self,
        blob: &[u8],
        key_material: &[u8; 32],
    ) -> Result<usize, MobileError> {
        if key_material == &[0u8; 32] {
            return Err(MobileError::InvalidSignature);
        }
        if blob.len() > MAX_ENCRYPTED_DRAFT_STORE_BYTES {
            return Err(MobileError::Codec(
                "draft store exceeds size cap".to_owned(),
            ));
        }
        if blob.len() < DRAFT_STORE_HEADER_LEN + 16 {
            return Err(MobileError::Codec("draft store too short".to_owned()));
        }
        let header = &blob[..DRAFT_STORE_HEADER_LEN];
        if &header[0..4] != DRAFT_STORE_MAGIC || header[4] != DRAFT_STORE_VERSION {
            return Err(MobileError::Codec("invalid draft store header".to_owned()));
        }
        let salt_bytes = &header[5..21];
        let nonce_bytes: [u8; 12] = header[21..33]
            .try_into()
            .map_err(|_| MobileError::Codec("invalid draft store nonce".to_owned()))?;

        let salt = Salt::new(HKDF_SHA256, salt_bytes);
        let prk = salt.extract(key_material);
        let mut subkey = Zeroizing::new([0u8; 32]);
        prk.expand(&[DRAFT_STORE_INFO], KeyLen(32))
            .map_err(|_| MobileError::InvalidSignature)?
            .fill(subkey.as_mut())
            .map_err(|_| MobileError::InvalidSignature)?;

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, subkey.as_ref())
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(blob[DRAFT_STORE_HEADER_LEN..].to_vec());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(header),
                &mut buf,
            )
            .map_err(|_| MobileError::InvalidSignature)?;

        let (drafts, rest): (Vec<OfflineDraft>, &[u8]) =
            postcard::take_from_bytes(plain).map_err(|e| MobileError::Codec(e.to_string()))?;
        if !rest.is_empty() {
            return Err(MobileError::Codec(
                "trailing bytes in draft store".to_owned(),
            ));
        }

        // Validate every draft atomically before mutating self.
        let mut pending_keys = self.seen_keys.clone();
        let mut pending_queue_len = self.queue.len();
        let mut pending_total_bytes = self.total_bytes;
        for draft in &drafts {
            if draft.idempotency_key.0 == [0u8; 16] {
                return Err(MobileError::InvalidSignature);
            }
            if draft.target_vault_id == Some([0u8; 32]) {
                return Err(MobileError::Codec(
                    "target_vault_id must not be all zeroes".to_owned(),
                ));
            }
            if let Some(rel) = draft.target_rel_path.as_deref()
                && !srx_policy::is_safe_vault_rel_path(rel)
            {
                return Err(MobileError::Codec(format!(
                    "unsafe vault target path: {rel}"
                )));
            }
            if let Some(date) = draft.capture_utc_date.as_deref()
                && !validate_capture_utc_date(date)
            {
                return Err(MobileError::Codec(format!(
                    "invalid capture_utc_date: {date}"
                )));
            }
            if self.replayed_keys.contains(&draft.idempotency_key.0) {
                return Err(MobileError::NonceReplayed);
            }
            if draft.body.len() > MAX_DRAFT_BODY_BYTES {
                return Err(MobileError::DraftTooLarge {
                    bytes: draft.body.len(),
                    max_bytes: MAX_DRAFT_BODY_BYTES,
                });
            }
            let mut stripped = strip_obfuscation(&draft.body);
            let has_secret = matches!(
                self.secrets.scan(draft.body.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) || matches!(
                self.secrets.scan(stripped.as_bytes()),
                ScrubStatus::SecretFound { .. }
            );
            stripped.zeroize();
            if has_secret {
                return Err(MobileError::SecretBlocked);
            }
            let digest = draft_payload_digest(&draft.body, draft.requires_approval);
            if let Some(prev) = pending_keys.get(&draft.idempotency_key.0) {
                if !bool::from(prev.ct_eq(&digest)) {
                    return Err(MobileError::NonceReplayed);
                }
                continue;
            }
            if pending_queue_len >= MAX_OFFLINE_DRAFTS || pending_keys.len() >= MAX_DRAFT_KEYS {
                return Err(MobileError::Codec("offline draft queue full".to_owned()));
            }
            if pending_total_bytes.saturating_add(draft.body.len()) > MAX_TOTAL_DRAFT_BYTES {
                return Err(MobileError::Codec(
                    "offline draft byte cap reached".to_owned(),
                ));
            }
            pending_keys.insert(draft.idempotency_key.0, digest);
            pending_queue_len = pending_queue_len.saturating_add(1);
            pending_total_bytes = pending_total_bytes.saturating_add(draft.body.len());
        }

        let mut count = self.queue.len();
        for mut draft in drafts {
            let key = draft.idempotency_key;
            let body = std::mem::take(&mut draft.body);
            let req = draft.requires_approval;
            let vault_id = draft.target_vault_id;
            let rel_path = draft.target_rel_path.take();
            let utc_date = draft.capture_utc_date.take();
            count = self.enqueue_outliner(key, body, req, vault_id, rel_path, utc_date)?;
        }
        Ok(count)
    }

    /// Clears queued draft text on memory pressure or suspension.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.total_bytes = 0;
    }
}

fn validate_capture_utc_date(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 {
        return false;
    }
    let sep = bytes[4];
    if (sep != b'-' && sep != b'_') || bytes[7] != sep {
        return false;
    }
    let digits_ok = bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit);
    if !digits_ok {
        return false;
    }
    let Ok(month) = raw[5..7].parse::<u8>() else {
        return false;
    };
    let Ok(day) = raw[8..10].parse::<u8>() else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// Offline queue for tablet stylus strokes. Deduplicates entries by `stroke_id` (`VER-SURF-14`).
#[derive(Debug, Default)]
pub struct StylusQueue {
    strokes: Vec<StylusStroke>,
    seen_ids: BTreeSet<u64>,
}

impl StylusQueue {
    /// Creates an empty stylus stroke queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Buffers one stroke if `stroke_id` is new and the queue stays within [`MAX_STYLUS_STROKES`].
    pub fn push(&mut self, stroke: StylusStroke) -> bool {
        if stroke.points.is_empty() || stroke.points.len() > MAX_STYLUS_POINTS_PER_STROKE {
            return false;
        }
        if self.strokes.len() >= MAX_STYLUS_STROKES {
            return false;
        }
        if !self.seen_ids.contains(&stroke.stroke_id)
            && self.seen_ids.len() >= MAX_STYLUS_STROKES * 4
        {
            return false;
        }
        if !self.seen_ids.insert(stroke.stroke_id) {
            return false;
        }
        self.strokes.push(stroke);
        true
    }

    /// Checks stroke metadata, point bounds, finite coordinates, and queue capacity before push.
    pub fn push_validated(&mut self, stroke: StylusStroke) -> Result<bool, MobileError> {
        if stroke.doc_ref.trim().is_empty()
            || stroke.doc_ref.len() > MAX_STYLUS_DOC_REF_BYTES
            || stroke.doc_ref.contains("..")
            || stroke.doc_ref.contains('\\')
            || stroke
                .doc_ref
                .chars()
                .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec(
                "stylus doc_ref is empty, oversized, or unsafe".to_owned(),
            ));
        }
        if stroke.points.is_empty() || stroke.points.len() > MAX_STYLUS_POINTS_PER_STROKE {
            return Err(MobileError::Codec(format!(
                "stylus stroke point count {} out of bounds (1..={MAX_STYLUS_POINTS_PER_STROKE})",
                stroke.points.len()
            )));
        }
        for pt in &stroke.points {
            if !pt.x_px.is_finite()
                || !pt.y_px.is_finite()
                || !pt.pressure.is_finite()
                || !(0.0..=1.0).contains(&pt.pressure)
                || !pt.tilt_x_deg.is_finite()
                || !pt.tilt_y_deg.is_finite()
                || pt.timestamp_ns < 0
            {
                return Err(MobileError::Codec(
                    "stylus point contains invalid coordinate, pressure, or timestamp".to_owned(),
                ));
            }
        }
        if self.strokes.len() >= MAX_STYLUS_STROKES {
            return Err(MobileError::Codec("stylus queue full".to_owned()));
        }
        Ok(self.push(stroke))
    }

    /// Drains all buffered strokes for handoff sync.
    pub fn drain(&mut self) -> Vec<StylusStroke> {
        std::mem::take(&mut self.strokes)
    }
}

/// Controller for TV D-pad focus and overscan safe areas (`VER-SURF-15`).
#[derive(Clone, Debug)]
pub struct TvFocusController {
    pub safe_area: TvSafeArea,
    pub cols: u8,
    pub rows: u8,
    pub focus_col: u8,
    pub focus_row: u8,
    row_memory: BTreeMap<u8, u8>,
}

impl TvFocusController {
    /// Creates a TV controller with an overscan margin clamped to `5..=25%` (`INV-SURF-11`).
    pub fn new(mut safe_area: TvSafeArea, cols: u8, rows: u8) -> Self {
        safe_area.overscan_margin_pct = safe_area.overscan_margin_pct.clamp(5, 25);
        Self {
            safe_area,
            cols: cols.max(1),
            rows: rows.max(1),
            focus_col: 0,
            focus_row: 0,
            row_memory: BTreeMap::new(),
        }
    }

    /// Returns the last focused column remembered for `row`, if any.
    #[must_use]
    pub fn last_col_for_row(&self, row: u8) -> Option<u8> {
        self.row_memory.get(&row).copied()
    }

    /// Clears all remembered per-row column positions.
    pub fn clear_row_memory(&mut self) {
        self.row_memory.clear();
    }

    /// Moves focus along rail rows while remembering and restoring each row's last column.
    pub fn step_rail(&mut self, dir: DpadDirection) -> Result<u64, MobileError> {
        let max_col = self.cols.saturating_sub(1);
        let max_row = self.rows.saturating_sub(1);
        match dir {
            DpadDirection::Left => {
                self.focus_col = self.focus_col.saturating_sub(1);
                self.row_memory.insert(self.focus_row, self.focus_col);
            }
            DpadDirection::Right => {
                self.focus_col = self.focus_col.saturating_add(1).min(max_col);
                self.row_memory.insert(self.focus_row, self.focus_col);
            }
            DpadDirection::Up => {
                self.row_memory.insert(self.focus_row, self.focus_col);
                self.focus_row = self.focus_row.saturating_sub(1);
                self.focus_col = self
                    .row_memory
                    .get(&self.focus_row)
                    .copied()
                    .unwrap_or(self.focus_col)
                    .min(max_col);
            }
            DpadDirection::Down => {
                self.row_memory.insert(self.focus_row, self.focus_col);
                self.focus_row = self.focus_row.saturating_add(1).min(max_row);
                self.focus_col = self
                    .row_memory
                    .get(&self.focus_row)
                    .copied()
                    .unwrap_or(self.focus_col)
                    .min(max_col);
            }
            DpadDirection::Select | DpadDirection::Back => {
                self.row_memory.insert(self.focus_row, self.focus_col);
            }
        }
        let _ = max_row;
        Ok(u64::from(self.focus_row) * u64::from(self.cols) + u64::from(self.focus_col))
    }

    /// Moves focus from a D-pad input and clamps it inside the grid bounds.
    pub fn step(&mut self, dir: DpadDirection) -> Result<u64, MobileError> {
        match dir {
            DpadDirection::Left => self.focus_col = self.focus_col.saturating_sub(1),
            DpadDirection::Right => {
                self.focus_col = self
                    .focus_col
                    .saturating_add(1)
                    .min(self.cols.saturating_sub(1));
            }
            DpadDirection::Up => self.focus_row = self.focus_row.saturating_sub(1),
            DpadDirection::Down => {
                self.focus_row = self
                    .focus_row
                    .saturating_add(1)
                    .min(self.rows.saturating_sub(1));
            }
            DpadDirection::Select | DpadDirection::Back => {}
        }
        Ok(u64::from(self.focus_row) * u64::from(self.cols) + u64::from(self.focus_col))
    }

    /// Rejects destructive mutations from a TV remote (`INV-SURF-10`).
    pub fn confirm_mutation(&self, reversible: bool) -> Result<(), MobileError> {
        if !reversible {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(())
    }
}

/// Maximum serialized byte size accepted for [`MobileIdeSummary`].
pub const MAX_MOBILE_IDE_SUMMARY_BYTES: usize = 4_096;
/// Maximum byte length allowed for profile and locale labels in [`MobileIdeSummary`].
pub const MAX_MOBILE_IDE_LABEL_BYTES: usize = 64;

fn sanitize_ide_label(raw: &str, fallback: &str) -> String {
    let stripped = strip_obfuscation(raw);
    let mut cleaned = String::with_capacity(stripped.len().min(MAX_MOBILE_IDE_LABEL_BYTES));
    for ch in stripped.chars() {
        if ch.is_control() || crate::security::is_bidi_or_invisible_control(ch) {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > MAX_MOBILE_IDE_LABEL_BYTES {
            break;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Read-only companion IDE status summary synced from `srxd` (`VER-SURF-68`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileIdeSummary {
    pub workspace_trusted: bool,
    pub tasks_auto_run_denied: bool,
    pub active_profile: String,
    pub active_locale: String,
    pub problem_errors: u32,
    pub problem_warnings: u32,
    pub active_breakpoints: u32,
    pub tests_passed: u32,
    pub tests_failed: u32,
    pub zen_mode: bool,
}

impl Default for MobileIdeSummary {
    fn default() -> Self {
        Self {
            workspace_trusted: false,
            tasks_auto_run_denied: true,
            active_profile: "Default".to_owned(),
            active_locale: "en".to_owned(),
            problem_errors: 0,
            problem_warnings: 0,
            active_breakpoints: 0,
            tests_passed: 0,
            tests_failed: 0,
            zen_mode: false,
        }
    }
}

impl MobileIdeSummary {
    /// Projects IDE workbench summary pages onto a [`crate::widgets::MobileTabPanelContainerView`].
    #[must_use]
    pub fn tab_panel_container_widget(
        &self,
        active_idx: usize,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTabPanelContainerView {
        let mut model = srx_kit::TabPanelContainerModel::new(
            1,
            "IDE Workbench",
            vec![
                srx_kit::TabPanelPage::new(
                    1,
                    "Problems",
                    vec![format!(
                        "errors={} warnings={}",
                        self.problem_errors, self.problem_warnings
                    )],
                ),
                srx_kit::TabPanelPage::new(
                    2,
                    "Tests",
                    vec![format!(
                        "passed={} failed={}",
                        self.tests_passed, self.tests_failed
                    )],
                ),
                srx_kit::TabPanelPage::new(
                    3,
                    "Trust",
                    vec![format!("trusted={}", self.workspace_trusted)],
                ),
            ],
        );
        let _ = model.set_active(active_idx);
        crate::widgets::MobileTabPanelContainerView::from_model(
            "ide-tab-panels",
            &model,
            max_rows,
            form,
        )
    }

    /// Projects IDE quick commands onto a [`crate::widgets::MobileCommandBarView`].
    #[must_use]
    pub fn command_bar_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileCommandBarView {
        let model = srx_kit::CommandBarModel::new(
            1,
            "IDE Commands",
            vec![
                srx_kit::CommandBarItem::button(1, "Problems"),
                srx_kit::CommandBarItem::separator(2),
                srx_kit::CommandBarItem::toggle(3, "Trusted", self.workspace_trusted),
            ],
        );
        crate::widgets::MobileCommandBarView::from_model("ide-command-bar", &model, form)
    }

    /// Projects IDE diagnostics summary onto a [`crate::widgets::MobileCollapsibleSectionView`].
    #[must_use]
    pub fn collapsible_section_widget(
        &self,
        expanded: bool,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileCollapsibleSectionView {
        let model = srx_kit::CollapsibleSectionModel::new(
            1,
            "Diagnostics Summary",
            vec![
                format!("errors: {}", self.problem_errors),
                format!("warnings: {}", self.problem_warnings),
                format!(
                    "tests: {} pass / {} fail",
                    self.tests_passed, self.tests_failed
                ),
            ],
            expanded,
        );
        crate::widgets::MobileCollapsibleSectionView::from_model(
            "ide-diagnostics-section",
            &model,
            max_rows,
            form,
        )
    }

    /// Projects IDE parity metrics onto a [`crate::widgets::MobileComparisonMatrixView`].
    #[must_use]
    pub fn comparison_matrix_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileComparisonMatrixView {
        let total = self.tests_passed.saturating_add(self.tests_failed);
        let pct = (self.tests_passed * 100)
            .checked_div(total)
            .unwrap_or(0)
            .min(100) as u8;
        let model = srx_kit::ComparisonMatrixModel::new(
            1,
            "IDE Parity",
            "Baseline",
            "Native",
            vec![srx_kit::ComparisonRow::new(
                1,
                "Tests",
                format!("{}/{}", self.tests_passed, total),
                pct,
                format!("{}/{}", self.tests_passed, total),
                pct,
                "0%",
                if self.tests_failed == 0 {
                    srx_kit::GaugeTone::Ok
                } else {
                    srx_kit::GaugeTone::Warn
                },
            )],
        )
        .with_evidence("Diagnostics", "Derived from IDE summary state.");
        crate::widgets::MobileComparisonMatrixView::from_model(
            "ide-comparison-matrix",
            &model,
            4,
            form,
        )
    }

    /// Projects IDE workflow stages onto a [`crate::widgets::MobilePipelineFlowDiagramView`].
    #[must_use]
    pub fn pipeline_flow_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobilePipelineFlowDiagramView {
        let model = srx_kit::PipelineFlowDiagramModel::new(
            1,
            "Execution Pipeline",
            vec![
                srx_kit::PipelineStage::new(1, "01", "Plan", "Spec DAG", srx_kit::GaugeTone::Info),
                srx_kit::PipelineStage::new(
                    2,
                    "02",
                    "Verify",
                    "Gate checks",
                    if self.tests_failed == 0 {
                        srx_kit::GaugeTone::Ok
                    } else {
                        srx_kit::GaugeTone::Warn
                    },
                ),
                srx_kit::PipelineStage::new(3, "03", "Land", "Signed push", srx_kit::GaugeTone::Ok),
            ],
        );
        crate::widgets::MobilePipelineFlowDiagramView::from_model("ide-pipeline-flow", &model, form)
    }

    /// Returns a fail-closed, sanitized copy with bounded labels and safe task policy.
    pub fn sanitized(&self) -> Self {
        let active_profile = sanitize_ide_label(&self.active_profile, "Default");
        let active_locale = sanitize_ide_label(&self.active_locale, "en");
        let tasks_auto_run_denied = if self.workspace_trusted {
            self.tasks_auto_run_denied
        } else {
            true
        };
        Self {
            workspace_trusted: self.workspace_trusted,
            tasks_auto_run_denied,
            active_profile,
            active_locale,
            problem_errors: self.problem_errors,
            problem_warnings: self.problem_warnings,
            active_breakpoints: self.active_breakpoints,
            tests_passed: self.tests_passed,
            tests_failed: self.tests_failed,
            zen_mode: self.zen_mode,
        }
    }

    /// Serializes a sanitized summary to JSON bytes within [`MAX_MOBILE_IDE_SUMMARY_BYTES`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        let clean = self.sanitized();
        let bytes = serde_json::to_vec(&clean).map_err(|e| MobileError::Codec(e.to_string()))?;
        if bytes.len() > MAX_MOBILE_IDE_SUMMARY_BYTES {
            return Err(MobileError::Codec(
                "mobile IDE summary exceeds size cap".to_owned(),
            ));
        }
        Ok(bytes)
    }

    /// Deserializes a bounded summary JSON payload and enforces fail-closed sanitization.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        if bytes.len() > MAX_MOBILE_IDE_SUMMARY_BYTES {
            return Err(MobileError::Codec(
                "mobile IDE summary exceeds size cap".to_owned(),
            ));
        }
        let parsed: Self =
            serde_json::from_slice(bytes).map_err(|e| MobileError::Codec(e.to_string()))?;
        Ok(parsed.sanitized())
    }

    /// Projects IDE summary metadata onto a [`crate::widgets::MobilePropertyInspectorView`].
    #[must_use]
    pub fn property_inspector_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobilePropertyInspectorView {
        let model = srx_kit::PropertyInspectorModel::new(
            1,
            "IDE Summary",
            vec![
                srx_kit::PropertyEntry::new(
                    1,
                    "Trust",
                    "workspace_trusted",
                    self.workspace_trusted.to_string(),
                )
                .with_read_only(true),
                srx_kit::PropertyEntry::new(2, "IDE", "profile", &self.active_profile)
                    .with_read_only(true),
                srx_kit::PropertyEntry::new(3, "IDE", "locale", &self.active_locale)
                    .with_read_only(true),
                srx_kit::PropertyEntry::new(4, "Diag", "errors", self.problem_errors.to_string())
                    .with_read_only(true),
                srx_kit::PropertyEntry::new(
                    5,
                    "Diag",
                    "warnings",
                    self.problem_warnings.to_string(),
                )
                .with_read_only(true),
            ],
        );
        crate::widgets::MobilePropertyInspectorView::from_model(
            "ide-summary-inspector",
            &model,
            max_rows,
            form,
        )
    }
}

/// Thin companion observer wrapper for `J13` Structured Output and Eval Gates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MobileEvalGateState {
    pub view: srx_kit::EvalGateView,
}

impl MobileEvalGateState {
    /// Projects eval gate pass rate onto a [`crate::widgets::MobileRatingControlView`].
    #[must_use]
    pub fn rating_control_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileRatingControlView {
        let total = self.view.cases.len();
        let passed = self.view.cases.iter().filter(|c| c.passed).count();
        let stars = if total > 0 && passed == total { 5 } else { 2 };
        let model =
            srx_kit::RatingControlModel::new(1, "Gate Quality", 5, stars).with_read_only(true);
        crate::widgets::MobileRatingControlView::from_model("eval-gate-rating", &model, form)
    }

    /// Creates a pending fail-closed mobile eval gate state.
    pub fn new(grammar_id: &str, schema_digest_hex: &str, prompt_tokens: u32) -> Self {
        Self {
            view: srx_kit::EvalGateView::new(grammar_id, schema_digest_hex, prompt_tokens),
        }
    }

    /// Records one sanitized eval case and recomputes fail-closed status.
    pub fn record_case(&mut self, id: &str, schema_name: &str, passed: bool, detail: &str) {
        self.view.record_case(id, schema_name, passed, detail);
    }

    /// Returns `true` only when at least one case passed and zero cases failed.
    pub const fn can_promote(&self) -> bool {
        self.view.can_promote()
    }

    /// Returns the compact cross-surface status badge.
    pub fn summary_badge(&self) -> String {
        self.view.summary_badge()
    }

    /// Projects eval gate pass progress onto a tickless [`crate::widgets::MobileProgressView`].
    #[must_use]
    pub fn progress_widget(&self) -> crate::widgets::MobileProgressView {
        let total = self
            .view
            .passed_cases
            .saturating_add(self.view.failed_cases);
        let bps = u64::from(self.view.passed_cases)
            .saturating_mul(u64::from(srx_kit::MAX_PROGRESS_BPS))
            .checked_div(u64::from(total))
            .unwrap_or(0) as u16;
        let meter = srx_kit::ProgressMeterModel::new(1, "Eval Gate", bps)
            .with_status_tag(self.view.status.label());
        crate::widgets::MobileProgressView::from_model("eval-gate-progress", &meter)
    }
}

/// Thin companion wrapper bridging `PtcTraceViewModel` into the frozen `MobileApprovalCard` lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobilePtcTraceState {
    pub view: srx_kit::PtcTraceViewModel,
}

impl MobilePtcTraceState {
    /// Projects a [`srx_proto::PtcRunRep`] onto a mobile or read-only TV companion view model.
    #[must_use]
    pub fn from_run_rep(rep: &srx_proto::PtcRunRep, kiosk_tv: bool) -> Self {
        let surface = if kiosk_tv {
            srx_proto::SurfaceKind::TvKiosk
        } else {
            srx_proto::SurfaceKind::Mobile
        };
        Self {
            view: srx_kit::PtcTraceViewModel::from_run_rep(rep, surface, false),
        }
    }

    /// Returns the compact cross-surface status pill safe for TV kiosks (`INV-SURF-10`).
    #[must_use]
    pub fn status_pill(&self) -> &srx_kit::PtcStatusPill {
        &self.view.status_pill
    }

    /// Converts a pending PTC approval into a validated [`crate::MobileApprovalCard`].
    ///
    /// Refuses suspended approvals on TV kiosks with [`MobileError::TvRemoteConfirmRejected`].
    pub fn to_mobile_approval_card(
        &self,
        kiosk_tv: bool,
    ) -> Result<Option<crate::MobileApprovalCard>, MobileError> {
        if (kiosk_tv || self.view.is_tv_readonly())
            && matches!(self.view.status, srx_kit::PtcTraceStatus::Suspended)
        {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        let Some(banner) = self.view.approval_banner.as_ref() else {
            return Ok(None);
        };
        let origin = banner.server_id.as_deref().unwrap_or("local");
        let raw_scope = format!(
            "{} on {} (origin={origin}, taint={})",
            banner.tool_name,
            banner.resource_path,
            srx_kit::trust_rank_label(banner.taint_rank),
        );
        let (scope_summary, _) = srx_kit::sanitize_ptc_display(&raw_scope, 4_096);
        let raw_badge = if banner.non_reversible {
            format!(
                "{} NON-REVERSIBLE",
                srx_kit::action_risk_label(banner.action_risk)
            )
        } else {
            srx_kit::action_risk_label(banner.action_risk).to_owned()
        };
        let (risk_badge, _) = srx_kit::sanitize_ptc_display(&raw_badge, 64);
        let impacted_files = u32::try_from(self.view.rolled_back_paths.len().max(1)).unwrap_or(1);
        let card = crate::MobileApprovalCard {
            request_id: banner.checkpoint_id,
            scope_summary,
            impacted_files,
            impacted_symbols: 0,
            prompt_options: vec!["Allow Once".to_owned(), "Deny".to_owned()],
            risk_badge,
            reversible: !banner.non_reversible,
        };
        crate::ApprovalVerifier::validate_card(&card)?;
        Ok(Some(card))
    }

    /// Builds a `CMD_PTC_RESUME` request when interactive; rejects `TvKiosk` (`INV-SURF-10`).
    pub fn build_resume_request(
        &self,
        session_id: srx_proto::SessionId,
        approved: bool,
        kiosk_tv: bool,
    ) -> Result<Option<srx_proto::PtcResumeReq>, MobileError> {
        if kiosk_tv || self.view.is_tv_readonly() {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(self.view.build_resume_request(session_id, approved))
    }

    /// Builds a `CMD_PTC_ROLLBACK` request when interactive; rejects `TvKiosk` (`INV-SURF-10`).
    pub fn build_rollback_request(
        &self,
        kiosk_tv: bool,
    ) -> Result<Option<srx_proto::PtcRollbackReq>, MobileError> {
        if kiosk_tv || self.view.is_tv_readonly() {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(self.view.build_rollback_request())
    }

    /// Builds a lazy `CMD_PTC_READ_SPAN` request when interactive; rejects `TvKiosk` (`INV-SURF-10`).
    pub fn build_read_span_request(
        &self,
        session_id: srx_proto::SessionId,
        step_index: u32,
        kiosk_tv: bool,
    ) -> Result<Option<srx_proto::PtcReadSpanReq>, MobileError> {
        if kiosk_tv || self.view.is_tv_readonly() {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(self.view.build_read_span_request(session_id, step_index))
    }
}

/// Hard row and shard cap matching `HubDisplayShard` (`<= 100`).
pub const MAX_MOBILE_MARKET_ROWS: usize = srx_proto::HUB_MAX_DISPLAY_SHARD_ROWS;
/// Maximum UTF-8 byte length accepted for a mobile marketplace query.
pub const MAX_MOBILE_MARKET_QUERY_BYTES: usize = 256;
const MAX_MOBILE_ROOT_JSON_BYTES: usize = 256 * 1024;
const MAX_MOBILE_MARKET_ID_BYTES: usize = 128;
const MAX_MOBILE_MARKET_SUMMARY_BYTES: usize = 512;

fn sanitize_market_text(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&c| !c.is_control() && !crate::security::is_bidi_or_invisible_control(c))
        .collect();
    let (redacted, _) = srx_policy::LinearSecretMatcher::new().redact(&stripped);
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let mut end = max_bytes;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

fn is_valid_class_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

/// Verified, bounded, read-only Sharbh Marketplace catalog for mobile/tablet/TV companions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobileMarketplaceCatalog {
    snapshot_version: u64,
    revocation_epoch: u64,
    source: String,
    shard_ids: Vec<String>,
    rows: Vec<crate::types::MobileMarketplaceRow>,
}

impl MobileMarketplaceCatalog {
    /// Projects the catalog search state onto a [`crate::widgets::MobileSearchFilterBarView`].
    #[must_use]
    pub fn search_filter_bar_widget(
        &self,
        query: &str,
        match_count: u32,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileSearchFilterBarView {
        let model =
            srx_kit::SearchFilterBarModel::new(1, "Catalog Search", "Filter id, class, or SPDX")
                .with_query(query)
                .with_matches(u32::from(match_count > 0), match_count);
        crate::widgets::MobileSearchFilterBarView::from_model(
            "marketplace-search-filter",
            &model,
            form,
        )
    }

    /// Projects empty catalog state onto a [`crate::widgets::MobileEmptyStateCardView`].
    #[must_use]
    pub fn empty_state_card_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileEmptyStateCardView {
        let model = srx_kit::EmptyStateCardModel::new(
            1,
            srx_kit::ToastSeverity::Info,
            "No Catalog Entries",
            "No verified marketplace entries match this filter.",
        )
        .with_action("Reset Filter");
        crate::widgets::MobileEmptyStateCardView::from_model(
            "marketplace-empty-state",
            &model,
            form,
        )
    }

    /// Projects catalog loading state onto a [`crate::widgets::MobileSkeletonPlaceholderView`].
    #[must_use]
    pub fn loading_skeleton_widget(
        &self,
        loading: bool,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileSkeletonPlaceholderView {
        let model = srx_kit::SkeletonPlaceholderModel::new(
            1,
            "Plugin Catalog",
            srx_kit::SkeletonVariant::Lines,
            3,
        )
        .with_active(loading);
        crate::widgets::MobileSkeletonPlaceholderView::from_model(
            "marketplace-loading-skeleton",
            &model,
            form,
        )
    }

    /// Projects active shard tags onto a [`crate::widgets::MobileTagInputView`].
    #[must_use]
    pub fn tag_input_widget(
        &self,
        draft: &str,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTagInputView {
        let mut model = srx_kit::TagInputModel::new(1, "Catalog Shards", self.shard_ids.clone());
        if !draft.is_empty() {
            model.set_draft(draft);
        }
        crate::widgets::MobileTagInputView::from_model("marketplace-shard-tags", &model, form)
    }

    /// Projects catalog shard capabilities onto a [`crate::widgets::MobileTransferListView`].
    #[must_use]
    pub fn capability_transfer_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTransferListView {
        let selected: Vec<srx_kit::TransferItem> = self
            .shard_ids
            .iter()
            .enumerate()
            .map(|(idx, shard)| srx_kit::TransferItem::new((idx + 1) as u64, shard))
            .collect();
        let base_id = (selected.len() + 1) as u64;
        let available = vec![
            srx_kit::TransferItem::new(base_id, "rules"),
            srx_kit::TransferItem::new(base_id + 1, "skills"),
        ];
        let model = srx_kit::TransferListModel::new(1, "Catalog Capabilities", available, selected);
        crate::widgets::MobileTransferListView::from_model(
            "marketplace-capability-transfer",
            &model,
            form,
        )
    }

    /// Projects catalog highlights onto a [`crate::widgets::MobileBentoGridView`].
    #[must_use]
    pub fn bento_grid_widget(
        &self,
        max_cards: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileBentoGridView {
        let model = srx_kit::BentoGridModel::new(
            1,
            "Catalog Highlights",
            vec![
                srx_kit::BentoCard::new(
                    1,
                    6,
                    "Snapshot",
                    format!("v{}", self.snapshot_version),
                    "Verified catalog",
                    srx_kit::GaugeTone::Ok,
                ),
                srx_kit::BentoCard::new(
                    2,
                    6,
                    "Shards",
                    format!("{} active", self.shard_ids.len()),
                    "Signed manifests",
                    srx_kit::GaugeTone::Accent,
                )
                .with_href("https://docs.sharbh.dev/toolkit"),
            ],
        );
        crate::widgets::MobileBentoGridView::from_model(
            "marketplace-bento-grid",
            &model,
            max_cards,
            form,
        )
    }

    /// Returns the verified snapshot version loaded into this catalog (`0` when empty).
    pub const fn snapshot_version(&self) -> u64 {
        self.snapshot_version
    }

    /// Returns the verified revocation epoch loaded into this catalog (`0` when empty).
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Returns the committed display shard identifiers advertised by the snapshot.
    pub fn shard_ids(&self) -> &[String] {
        &self.shard_ids
    }

    /// Verifies a signed static Hub snapshot against a pinned TUF root and populates the catalog.
    pub fn load_verified_snapshot(
        &mut self,
        snapshot_json: &[u8],
        root_json: &[u8],
        now_utc_secs: i64,
    ) -> Result<(usize, usize), MobileError> {
        if snapshot_json.is_empty() || snapshot_json.len() > srx_proto::HUB_MAX_SNAPSHOT_BYTES {
            return Err(MobileError::Codec(
                "marketplace snapshot size out of bounds".to_owned(),
            ));
        }
        if root_json.is_empty() || root_json.len() > MAX_MOBILE_ROOT_JSON_BYTES {
            return Err(MobileError::Codec(
                "marketplace root size out of bounds".to_owned(),
            ));
        }
        let root: srx_proto::TufRootMetadata = serde_json::from_slice(root_json)
            .map_err(|e| MobileError::Codec(format!("invalid hub root metadata: {e}")))?;
        let verified = srx_policy::hub::verify_static_hub_snapshot(
            snapshot_json,
            &root,
            &srx_proto::TufClientState::default(),
            now_utc_secs,
            srx_policy::hub::HubVerifyOptions::default(),
        )
        .map_err(|e| MobileError::Codec(format!("hub snapshot verification failed: {e}")))?;

        let mut rows: Vec<crate::types::MobileMarketplaceRow> = verified
            .manifests
            .values()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|entry| {
                let m = &entry.manifest;
                let id = sanitize_market_text(&m.id, MAX_MOBILE_MARKET_ID_BYTES);
                let version = sanitize_market_text(&m.version, 64);
                let coordinate = sanitize_market_text(
                    &format!("{}/{id}@{version}", srx_proto::HUB_DEFAULT_TAP_ID),
                    MAX_MOBILE_MARKET_QUERY_BYTES,
                );
                crate::types::MobileMarketplaceRow {
                    install_command: Some(format!("srx plugin add {coordinate}")),
                    coordinate,
                    id,
                    class: sanitize_market_text(m.class.as_str(), 64),
                    version,
                    summary: String::new(),
                    license_spdx: sanitize_market_text(&m.license_spdx, MAX_MOBILE_MARKET_ID_BYTES),
                    trust_tier: "signed_manifest".to_owned(),
                    status: "active".to_owned(),
                    byte_size: m.byte_size,
                    sha256: sanitize_market_text(&m.sha256, 64),
                }
            })
            .collect();
        rows.sort_by(|a, b| a.id.cmp(&b.id));

        let shard_ids: Vec<String> = verified
            .snapshot
            .display_shards
            .iter()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|s| sanitize_market_text(&s.shard_id, MAX_MOBILE_MARKET_ID_BYTES))
            .collect();

        let row_count = rows.len();
        let shard_count = shard_ids.len();
        self.snapshot_version = verified.snapshot.version;
        self.revocation_epoch = verified.revocation.epoch;
        self.source = "verified_snapshot".to_owned();
        self.shard_ids = shard_ids;
        self.rows = rows;
        Ok((row_count, shard_count))
    }

    /// Loads a `MARKET_SEARCH` (`0x0F81`) response with fail-closed sanitization and caps.
    pub fn load_search_response(&mut self, resp: &srx_proto::MarketSearchResp) {
        self.snapshot_version = resp.snapshot_version;
        self.revocation_epoch = resp.revocation_epoch;
        self.source = sanitize_market_text(&resp.source, 64);
        self.shard_ids = resp
            .shards
            .iter()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|s| sanitize_market_text(&s.shard_id, MAX_MOBILE_MARKET_ID_BYTES))
            .collect();
        self.rows = resp
            .rows
            .iter()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|r| {
                let trust_tier = sanitize_market_text(&r.trust_tier, 32);
                let status = sanitize_market_text(&r.status, 32);
                let install_command = if trust_tier == "blocked" || status == "tombstone" {
                    None
                } else {
                    r.install_command
                        .as_deref()
                        .map(|cmd| sanitize_market_text(cmd, MAX_MOBILE_MARKET_QUERY_BYTES))
                };
                crate::types::MobileMarketplaceRow {
                    coordinate: sanitize_market_text(&r.coordinate, MAX_MOBILE_MARKET_QUERY_BYTES),
                    id: sanitize_market_text(&r.id, MAX_MOBILE_MARKET_ID_BYTES),
                    class: sanitize_market_text(&r.class, 64),
                    version: sanitize_market_text(&r.version, 64),
                    summary: sanitize_market_text(&r.summary, MAX_MOBILE_MARKET_SUMMARY_BYTES),
                    license_spdx: sanitize_market_text(&r.license_spdx, MAX_MOBILE_MARKET_ID_BYTES),
                    trust_tier,
                    status,
                    byte_size: r.byte_size,
                    sha256: sanitize_market_text(&r.sha256, 64),
                    install_command,
                }
            })
            .collect();
    }

    /// Searches loaded catalog rows deterministically with prefix-first ranking.
    pub fn query(
        &self,
        raw_query: &str,
        class: Option<&str>,
        include_tombstone: bool,
        limit: u16,
    ) -> Result<crate::types::MobileMarketplacePage, MobileError> {
        if raw_query.len() > MAX_MOBILE_MARKET_QUERY_BYTES {
            return Err(MobileError::Codec(format!(
                "marketplace query exceeds {MAX_MOBILE_MARKET_QUERY_BYTES} bytes"
            )));
        }
        if raw_query
            .chars()
            .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec(
                "marketplace query contains control or BiDi characters".to_owned(),
            ));
        }
        let max_rows = u16::try_from(MAX_MOBILE_MARKET_ROWS).unwrap_or(100);
        if limit == 0 || limit > max_rows {
            return Err(MobileError::Codec(format!(
                "marketplace limit must be in 1..={max_rows}"
            )));
        }
        if let Some(cls) = class
            && (cls
                .chars()
                .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
                || !is_valid_class_slug(cls))
        {
            return Err(MobileError::Codec(
                "marketplace class filter must be lowercase ASCII slug".to_owned(),
            ));
        }

        let needle = raw_query.trim().to_ascii_lowercase();
        let mut ranked: Vec<(u8, String, crate::types::MobileMarketplaceRow)> = Vec::new();
        for row in &self.rows {
            if row.status == "tombstone" && !include_tombstone {
                continue;
            }
            if let Some(cls) = class
                && !row.class.eq_ignore_ascii_case(cls)
            {
                continue;
            }
            let id_l = row.id.to_ascii_lowercase();
            let coord_l = row.coordinate.to_ascii_lowercase();
            let rank = if needle.is_empty() || id_l == needle {
                0
            } else if id_l.starts_with(&needle) {
                1
            } else if id_l.contains(&needle) || coord_l.contains(&needle) {
                2
            } else if row.summary.to_ascii_lowercase().contains(&needle)
                || row.class.to_ascii_lowercase().contains(&needle)
                || row.version.to_ascii_lowercase().contains(&needle)
                || row.license_spdx.to_ascii_lowercase().contains(&needle)
            {
                3
            } else {
                continue;
            };
            ranked.push((rank, row.id.clone(), row.clone()));
        }
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let total_matched = u32::try_from(ranked.len()).unwrap_or(u32::MAX);
        let rows = ranked
            .into_iter()
            .take(usize::from(limit))
            .map(|(_, _, row)| row)
            .collect();
        Ok(crate::types::MobileMarketplacePage {
            snapshot_version: self.snapshot_version,
            revocation_epoch: self.revocation_epoch,
            source: self.source.clone(),
            total_matched,
            rows,
            shard_ids: self.shard_ids.clone(),
        })
    }

    /// Projects verified marketplace rows onto a [`crate::widgets::MobileDataTableView`].
    #[must_use]
    pub fn data_table_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileDataTableView {
        let cols = vec![
            srx_kit::TableColumn::new(1, "ID", 24),
            srx_kit::TableColumn::new(2, "Class", 14),
            srx_kit::TableColumn::new(3, "Trust", 16),
            srx_kit::TableColumn::new(4, "Version", 12),
            srx_kit::TableColumn::new(5, "License", 14),
        ];
        let rows: Vec<srx_kit::TableRow> = self
            .rows
            .iter()
            .enumerate()
            .map(|(idx, row)| {
                srx_kit::TableRow::new(
                    idx as u64 + 1,
                    vec![
                        row.id.clone(),
                        row.class.clone(),
                        row.trust_tier.clone(),
                        row.version.clone(),
                        row.license_spdx.clone(),
                    ],
                )
            })
            .collect();
        let table = srx_kit::DataTableModel::new(1, "Marketplace", cols, rows);
        crate::widgets::MobileDataTableView::from_model(
            "marketplace-catalog",
            &table,
            max_rows,
            form,
        )
    }

    /// Projects catalog pagination onto a [`crate::widgets::MobilePaginationBarView`].
    #[must_use]
    pub fn pagination_widget(
        &self,
        page: u32,
        total_pages: u32,
        max_chars: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobilePaginationBarView {
        let model = srx_kit::PaginationBarModel::new(1, "Catalog Pages", page, total_pages);
        crate::widgets::MobilePaginationBarView::from_model(
            "marketplace-pagination",
            &model,
            max_chars,
            form,
        )
    }
}

/// Hard upper bound for cross-surface pinned sessions stored on mobile.
pub const MAX_PINNED_SESSIONS: usize = 64;

fn is_valid_mobile_pin_id(raw: &str) -> bool {
    if raw
        .chars()
        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
    {
        return false;
    }
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= 128
        && !trimmed.chars().any(char::is_whitespace)
}

/// Cross-surface pinned session order matching Desktop `OpenCodeDeskState` and `DrawerPinDrag`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinOrderState {
    pub pinned_ids: Vec<String>,
}

impl PinOrderState {
    /// Replaces pinned IDs while preserving first-seen order and enforcing bounds.
    pub fn replace_dedup(&mut self, ids: Vec<String>) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for id in ids {
            if !is_valid_mobile_pin_id(&id) || out.len() >= MAX_PINNED_SESSIONS {
                continue;
            }
            let trimmed = id.trim();
            if seen.insert(trimmed.to_owned()) {
                out.push(trimmed.to_owned());
            }
        }
        self.pinned_ids = out;
        self.pinned_ids.clone()
    }

    /// Toggles `session_id` in the pinned list.
    pub fn toggle(&mut self, session_id: &str) -> Vec<String> {
        if !is_valid_mobile_pin_id(session_id) {
            return self.pinned_ids.clone();
        }
        let trimmed = session_id.trim();
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == trimmed) {
            self.pinned_ids.remove(pos);
        } else if self.pinned_ids.len() < MAX_PINNED_SESSIONS {
            self.pinned_ids.push(trimmed.to_owned());
        }
        self.pinned_ids.clone()
    }

    /// Moves a pinned session one position earlier.
    pub fn move_up(&mut self, session_id: &str) -> Vec<String> {
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == session_id)
            && pos > 0
        {
            self.pinned_ids.swap(pos - 1, pos);
        }
        self.pinned_ids.clone()
    }

    /// Moves a pinned session one position later.
    pub fn move_down(&mut self, session_id: &str) -> Vec<String> {
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == session_id)
            && pos + 1 < self.pinned_ids.len()
        {
            self.pinned_ids.swap(pos, pos + 1);
        }
        self.pinned_ids.clone()
    }

    /// Moves an item from `from_idx` to `to_idx` (safe bounds check).
    pub fn reorder(&mut self, from_idx: usize, to_idx: usize) -> Vec<String> {
        if from_idx < self.pinned_ids.len() && to_idx < self.pinned_ids.len() {
            let item = self.pinned_ids.remove(from_idx);
            self.pinned_ids.insert(to_idx, item);
        }
        self.pinned_ids.clone()
    }
}

/// Mobile client preferences synchronized in parity with Desktop, Web, and TUI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileSettingsProfile {
    pub theme_slug: String,
    pub cvd_safe: bool,
    pub default_provider: String,
    pub default_model: String,
    pub default_agent_mode: String,
    pub reasoning_effort: String,
    pub compaction_buffer_pct: u8,
    pub require_biometric_tier3: bool,
    pub push_alerts_enabled: bool,
    pub voice_safety_gate: bool,
    pub diff_style: String,
}

impl Default for MobileSettingsProfile {
    fn default() -> Self {
        Self {
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            default_provider: "anthropic".to_owned(),
            default_model: "claude-sonnet-4".to_owned(),
            default_agent_mode: "Build".to_owned(),
            reasoning_effort: "medium".to_owned(),
            compaction_buffer_pct: 20,
            require_biometric_tier3: true,
            push_alerts_enabled: true,
            voice_safety_gate: true,
            diff_style: "unified".to_owned(),
        }
    }
}

impl MobileSettingsProfile {
    /// Projects the command palette hotkey onto a [`crate::widgets::MobileHotkeyRecorderView`].
    #[must_use]
    pub fn palette_hotkey_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileHotkeyRecorderView {
        let model = srx_kit::HotkeyRecorderModel::new(
            1,
            "Command Palette",
            Some(srx_kit::KeyBinding::new(true, false, false, false, "P")),
        );
        crate::widgets::MobileHotkeyRecorderView::from_model(
            "settings-palette-hotkey",
            &model,
            form,
        )
    }

    /// Clamps configurable compaction buffer to a safe `5..=50%` range.
    pub fn set_compaction_buffer_pct(&mut self, pct: u8) {
        self.compaction_buffer_pct = pct.clamp(5, 50);
    }

    /// Sets the default OpenCode agent mode if valid.
    pub fn set_default_agent_mode(&mut self, mode: &str) -> bool {
        if mode
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return false;
        }
        let canonical = match mode.trim().to_ascii_lowercase().as_str() {
            "build" => "Build",
            "plan" => "Plan",
            "general" => "General",
            "explore" => "Explore",
            _ => return false,
        };
        self.default_agent_mode = canonical.to_owned();
        true
    }

    /// Sets the diff style (`unified` or `split`) if valid.
    pub fn set_diff_style(&mut self, style: &str) -> bool {
        if style
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return false;
        }
        let canonical = match style.trim().to_ascii_lowercase().as_str() {
            "unified" => "unified",
            "split" => "split",
            _ => return false,
        };
        self.diff_style = canonical.to_owned();
        true
    }

    /// Sets the reasoning effort (`low`, `medium`, or `high`) if valid.
    pub fn set_reasoning_effort(&mut self, effort: &str) -> bool {
        if effort
            .chars()
            .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return false;
        }
        let canonical = match effort.trim().to_ascii_lowercase().as_str() {
            "low" => "low",
            "medium" => "medium",
            "high" => "high",
            _ => return false,
        };
        self.reasoning_effort = canonical.to_owned();
        true
    }

    /// Projects the default model selection onto a [`crate::widgets::MobileComboboxView`] snapshot.
    #[must_use]
    pub fn model_combobox_widget(
        &self,
        max_rows: usize,
        safety_sealed: bool,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileComboboxView {
        let mut models = vec![
            self.default_model.as_str(),
            "claude-sonnet-4",
            "claude-opus-4",
            "gpt-5",
            "local",
        ];
        models.dedup();
        let options = models
            .iter()
            .enumerate()
            .map(|(i, label)| srx_kit::ActionItemModel::new((i + 1) as u64, *label, ""))
            .collect();
        let mut combo = srx_kit::ComboboxModel::new(1, "Default Model", "Select model", options)
            .with_selected(0);
        if !safety_sealed {
            combo.open();
        }
        crate::widgets::MobileComboboxView::from_model(
            "settings-model-combobox",
            &combo,
            max_rows,
            safety_sealed,
            form,
        )
    }

    /// Projects boolean settings onto [`crate::widgets::MobileToggleView`] snapshots.
    #[must_use]
    pub fn toggle_widgets(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> Vec<crate::widgets::MobileToggleView> {
        vec![
            crate::widgets::MobileToggleView::from_model(
                "settings-cvd-safe",
                &srx_kit::ToggleModel::checkbox(1, "CVD Safe", self.cvd_safe),
                form,
            ),
            crate::widgets::MobileToggleView::from_model(
                "settings-biometric-tier3",
                &srx_kit::ToggleModel::checkbox(
                    2,
                    "Biometric Tier 3",
                    self.require_biometric_tier3,
                ),
                form,
            ),
            crate::widgets::MobileToggleView::from_model(
                "settings-push-alerts",
                &srx_kit::ToggleModel::checkbox(3, "Push Alerts", self.push_alerts_enabled),
                form,
            ),
            crate::widgets::MobileToggleView::from_model(
                "settings-voice-safety",
                &srx_kit::ToggleModel::checkbox(4, "Voice Safety Gate", self.voice_safety_gate),
                form,
            ),
        ]
    }
    /// Projects choice settings onto [`crate::widgets::MobileSelectView`] snapshots.
    #[must_use]
    pub fn select_widgets(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> Vec<crate::widgets::MobileSelectView> {
        let providers = ["anthropic", "openai", "google", "local"];
        let provider_idx = providers
            .iter()
            .position(|p| *p == self.default_provider)
            .unwrap_or(0);
        let provider_items = providers
            .iter()
            .enumerate()
            .map(|(i, p)| srx_kit::ActionItemModel::new((i + 1) as u64, *p, ""))
            .collect();
        let provider_model =
            srx_kit::SelectModel::new(1, "Provider", "Choose provider", provider_items)
                .with_selected(provider_idx);

        let modes = ["Build", "Plan", "General", "Explore"];
        let mode_idx = modes
            .iter()
            .position(|m| *m == self.default_agent_mode)
            .unwrap_or(0);
        let mode_items = modes
            .iter()
            .enumerate()
            .map(|(i, m)| srx_kit::ActionItemModel::new((i + 1) as u64, *m, ""))
            .collect();
        let mode_model = srx_kit::SelectModel::new(2, "Agent Mode", "Choose mode", mode_items)
            .with_selected(mode_idx);

        let efforts = ["low", "medium", "high"];
        let effort_idx = efforts
            .iter()
            .position(|e| *e == self.reasoning_effort)
            .unwrap_or(1);
        let effort_items = efforts
            .iter()
            .enumerate()
            .map(|(i, e)| srx_kit::ActionItemModel::new((i + 1) as u64, *e, ""))
            .collect();
        let effort_model =
            srx_kit::SelectModel::new(3, "Reasoning Effort", "Choose effort", effort_items)
                .with_selected(effort_idx);

        vec![
            crate::widgets::MobileSelectView::from_model(
                "settings-provider",
                &provider_model,
                form,
            ),
            crate::widgets::MobileSelectView::from_model("settings-agent-mode", &mode_model, form),
            crate::widgets::MobileSelectView::from_model(
                "settings-reasoning-effort",
                &effort_model,
                form,
            ),
        ]
    }

    /// Projects the compaction buffer percentage onto a [`crate::widgets::MobileNumericStepperView`].
    #[must_use]
    pub fn compaction_stepper_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileNumericStepperView {
        let model = srx_kit::NumericStepperModel::new(
            1,
            "Compaction Buffer",
            5,
            50,
            5,
            i64::from(self.compaction_buffer_pct),
        )
        .with_unit("%");
        crate::widgets::MobileNumericStepperView::from_model(
            "settings-compaction-buffer",
            &model,
            form,
        )
    }

    /// Projects the compaction buffer percentage onto a [`crate::widgets::MobileRangeSliderView`].
    #[must_use]
    pub fn compaction_slider_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileRangeSliderView {
        let model = srx_kit::RangeSliderModel::single(
            1,
            "Compaction Buffer",
            5,
            50,
            5,
            i64::from(self.compaction_buffer_pct),
        )
        .with_unit("%");
        crate::widgets::MobileRangeSliderView::from_model(
            "settings-compaction-slider",
            &model,
            form,
        )
    }

    /// Projects diff style preference onto a [`crate::widgets::MobileRadioGroupView`].
    #[must_use]
    pub fn diff_style_radio_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileRadioGroupView {
        let model = srx_kit::RadioGroupModel::new(
            1,
            "Diff Style",
            vec![
                srx_kit::RadioOption::new(1, "unified"),
                srx_kit::RadioOption::new(2, "split"),
            ],
            srx_kit::RadioOrientation::Horizontal,
        )
        .with_selected(usize::from(self.diff_style == "split"));
        crate::widgets::MobileRadioGroupView::from_model("settings-diff-style", &model, form)
    }
}

/// Fail-closed air-gap, proximity, and compute-mesh posture state for mobile, tablet, and TV.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobilePostureState {
    pub airgap: AirgapSurfaceView,
    pub proximity: ProximitySurfaceView,
    #[serde(default)]
    pub mesh: MeshBannerState,
    #[serde(default)]
    pub optical_frontier: Option<OpticalFrontierSurfaceView>,
}

impl Default for MobilePostureState {
    fn default() -> Self {
        Self {
            airgap: AirgapSurfaceView::default(),
            proximity: ProximitySurfaceView::disabled(),
            mesh: MeshBannerState::disabled(),
            optical_frontier: None,
        }
    }
}

impl MobilePostureState {
    fn sanitize_single_line_badge(raw: &str) -> String {
        sanitize_lane_b_display(raw)
            .chars()
            .filter(|c| !matches!(c, '\n' | '\r' | '\t'))
            .collect()
    }

    fn sanitize_airgap_view(mut view: AirgapSurfaceView) -> AirgapSurfaceView {
        view.badge_label = Self::sanitize_single_line_badge(&view.badge_label);
        if view.badge_label.is_empty() {
            view.badge_label =
                AirgapSurfaceView::from_posture(view.egress_tier, view.radio_advisory).badge_label;
        }
        if view
            .pending_receipt
            .as_ref()
            .is_some_and(|r| r.validate().is_err())
        {
            view.pending_receipt = None;
        }
        view
    }

    fn sanitize_proximity_view(mut view: ProximitySurfaceView) -> ProximitySurfaceView {
        if !view.radio_active {
            return ProximitySurfaceView::disabled();
        }
        view.badge_label = Self::sanitize_single_line_badge(&view.badge_label);
        view.hostname_exposure_warning =
            Self::sanitize_single_line_badge(&view.hostname_exposure_warning);
        view.controller_power_disclosure =
            Self::sanitize_single_line_badge(&view.controller_power_disclosure);
        view.oversize_fallback_hint =
            Self::sanitize_single_line_badge(&view.oversize_fallback_hint);
        if view
            .pairing_sheet
            .as_ref()
            .is_some_and(|s| s.validate().is_err())
        {
            view.pairing_sheet = None;
        }
        if view.validate().is_err() {
            ProximitySurfaceView::disabled()
        } else {
            view
        }
    }

    /// Projects airgap/proximity posture onto a [`crate::widgets::MobileAlertBannerView`].
    #[must_use]
    pub fn alert_banner_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileAlertBannerView {
        let (severity, title, message) = if self.airgap.egress_tier == EgressTier::AirgapLocal {
            (
                srx_kit::ToastSeverity::Warn,
                "Airgap Local",
                "Network egress blocked.",
            )
        } else if self.proximity.is_active_posture_valid() {
            (
                srx_kit::ToastSeverity::Warn,
                "Proximity Radio Active",
                "Local radio broadcast enabled.",
            )
        } else {
            (
                srx_kit::ToastSeverity::Pass,
                "Posture Nominal",
                "Egress policy active.",
            )
        };
        let model = srx_kit::AlertBannerModel::new(1, severity, title, message);
        crate::widgets::MobileAlertBannerView::from_model("posture-alert", &model, form)
    }

    /// Projects airgap/proximity posture hint onto a [`crate::widgets::MobileTooltipPopoverView`].
    #[must_use]
    pub fn tooltip_popover_widget(
        &self,
        safety_sealed: bool,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTooltipPopoverView {
        let (title, body) = if self.airgap.egress_tier == EgressTier::AirgapLocal {
            ("Airgap Hint", "Remote network egress is blocked.")
        } else if self.proximity.is_active_posture_valid() {
            ("Radio Hint", "Local proximity radio is active.")
        } else {
            ("Posture Hint", "Egress policy guards all requests.")
        };
        let model = srx_kit::TooltipPopoverModel::new(1, title, body, 0, 0, !safety_sealed);
        crate::widgets::MobileTooltipPopoverView::from_model(
            "posture-tooltip",
            &model,
            safety_sealed,
            form,
        )
    }

    /// Projects airgap/proximity posture onto a [`crate::widgets::MobileAvatarBadgeView`].
    #[must_use]
    pub fn avatar_badge_widget(
        &self,
        display_name: &str,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileAvatarBadgeView {
        let status = if self.airgap.egress_tier == EgressTier::AirgapLocal {
            srx_kit::PresenceStatus::Away
        } else if self.proximity.is_active_posture_valid() {
            srx_kit::PresenceStatus::Online
        } else {
            srx_kit::PresenceStatus::Offline
        };
        let model = srx_kit::AvatarBadgeModel::new(1, display_name, status)
            .with_subtitle(&self.airgap.badge_label);
        crate::widgets::MobileAvatarBadgeView::from_model("posture-avatar-badge", &model, form)
    }

    /// Projects a masked pairing PIN input onto a [`crate::widgets::MobilePinCodeInputView`].
    #[must_use]
    pub fn pairing_pin_widget(
        &self,
        length: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobilePinCodeInputView {
        let model = srx_kit::PinCodeInputModel::new(1, "Pairing PIN", length).with_masked(true);
        crate::widgets::MobilePinCodeInputView::from_model("posture-pairing-pin", &model, form)
    }

    /// Projects a masked pairing code onto a [`crate::widgets::MobileCopyableCodeChipView`].
    #[must_use]
    pub fn pairing_code_chip_widget(
        &self,
        code: &str,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileCopyableCodeChipView {
        let model = srx_kit::CopyableCodeChipModel::new(1, "Pairing Code", code).with_masked(true);
        crate::widgets::MobileCopyableCodeChipView::from_model("posture-pairing-code", &model, form)
    }

    /// Projects a latency budget range onto a [`crate::widgets::MobileDualRangeSliderView`].
    #[must_use]
    pub fn budget_range_widget(
        &self,
        low_ms: i64,
        high_ms: i64,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileDualRangeSliderView {
        let model =
            srx_kit::DualRangeSliderModel::new(1, "Latency Budget", 0, 200, low_ms, high_ms, 4)
                .with_unit("ms");
        crate::widgets::MobileDualRangeSliderView::from_model("posture-budget-range", &model, form)
    }

    /// Projects toolkit documentation link onto a [`crate::widgets::MobileLinkButtonView`].
    #[must_use]
    pub fn docs_link_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileLinkButtonView {
        let model = srx_kit::LinkButtonModel::new(
            1,
            "Prangri Docs",
            "https://docs.sharbh.dev/toolkit",
            srx_kit::LinkTargetKind::Docs,
        );
        crate::widgets::MobileLinkButtonView::from_model("posture-docs-link", &model, form)
    }

    /// Projects toolkit onboarding call-to-action onto a [`crate::widgets::MobileIslandCtaCardView`].
    #[must_use]
    pub fn island_cta_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileIslandCtaCardView {
        let model = srx_kit::IslandCtaCardModel::new(
            1,
            "Prangri",
            "Prangri Native Path",
            "Explore shared widget contracts.",
            "Toolkit Docs",
            "https://docs.sharbh.dev/toolkit",
        )
        .with_badges(vec![srx_kit::CtaBadge::new(
            "Apache-2.0",
            srx_kit::GaugeTone::Ok,
        )]);
        crate::widgets::MobileIslandCtaCardView::from_model("posture-island-cta", &model, form)
    }

    fn sanitize_mesh_banner(mut banner: MeshBannerState) -> MeshBannerState {
        banner.peers.truncate(MAX_MOBILE_MESH_PEERS);
        for peer in &mut banner.peers {
            peer.peer_short_id = sanitize_lane_b_display(&peer.peer_short_id);
            peer.active_device = peer.active_device.as_deref().map(sanitize_lane_b_display);
        }
        banner
    }
    /// Updates air-gap posture and forces proximity and mesh disabled while `AirgapLocal` is active.
    pub fn apply_airgap(&mut self, view: AirgapSurfaceView) {
        self.airgap = Self::sanitize_airgap_view(view);
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            self.proximity = ProximitySurfaceView::for_airgap_override();
            self.mesh = MeshBannerState::for_airgap_override();
        }
        if let Some(ref mut frontier) = self.optical_frontier {
            frontier.airgap_enforced = self.airgap.egress_tier == EgressTier::AirgapLocal;
        }
    }

    /// Stores a validated zero-RF optical `SyncFrontier` sheet synced to current air-gap state.
    pub fn apply_optical_frontier(
        &mut self,
        mut sheet: OpticalFrontierSurfaceView,
    ) -> Result<(), MobileError> {
        sheet.validate().map_err(MobileError::Codec)?;
        sheet.airgap_enforced = self.airgap.egress_tier == EgressTier::AirgapLocal;
        self.optical_frontier = Some(sheet);
        Ok(())
    }

    /// Clears any retained optical `SyncFrontier` sheet.
    pub fn clear_optical_frontier(&mut self) {
        self.optical_frontier = None;
    }

    /// Returns the sanitized one-line summary for the active optical `SyncFrontier` sheet.
    pub fn optical_frontier_summary(&self) -> Option<String> {
        let is_airgap = self.airgap.egress_tier == EgressTier::AirgapLocal;
        self.optical_frontier
            .as_ref()
            .filter(|sheet| sheet.validate().is_ok())
            .map(|sheet| {
                let mut effective = sheet.clone();
                effective.airgap_enforced |= is_airgap;
                effective.summary_line()
            })
    }

    /// Updates proximity posture, refusing activation while `AirgapLocal` is active.
    pub fn apply_proximity(&mut self, view: ProximitySurfaceView) {
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            self.proximity = ProximitySurfaceView::for_airgap_override();
        } else {
            self.proximity = Self::sanitize_proximity_view(view);
        }
    }

    /// Updates compute-mesh posture, refusing activation while `AirgapLocal` is active.
    pub fn apply_mesh(&mut self, banner: MeshBannerState) {
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            self.mesh = MeshBannerState::for_airgap_override();
        } else {
            self.mesh = Self::sanitize_mesh_banner(banner);
        }
    }

    /// Returns the compute-mesh badge label, or `None` under `AirgapLocal`.
    pub fn mesh_badge_label(&self) -> Option<String> {
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            return None;
        }
        self.mesh.badge_label()
    }

    /// Returns active badge labels without allowing `AIRGAP:LOCAL` and `BLE:ACTIVE` together.
    pub fn posture_badges(&self) -> Vec<&str> {
        let mut badges = Vec::with_capacity(2);
        if self.airgap.validate().is_ok() {
            badges.push(self.airgap.badge_label.as_str());
        } else if self.airgap.egress_tier == EgressTier::AirgapLocal {
            badges.push(srx_kit::AIRGAP_BADGE_LOCAL);
        }
        if self.airgap.egress_tier != EgressTier::AirgapLocal
            && self.proximity.is_active_posture_valid()
            && self.proximity.is_dtn_consistent()
            && !self.proximity.badge_label.trim().is_empty()
        {
            badges.push(self.proximity.badge_label.as_str());
        }
        badges
    }

    /// Returns ordered display badge lines, preserving zero-RF optical QR across `AirgapLocal`.
    pub fn posture_badge_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for raw in self.posture_badges() {
            let cleaned = Self::sanitize_single_line_badge(raw);
            if !cleaned.trim().is_empty() {
                lines.push(cleaned);
            }
        }
        if let Some(mesh) = self.mesh_badge_label() {
            lines.push(mesh);
        }
        if self.proximity.transport_mode.is_some()
            && !Self::sanitize_single_line_badge(&self.proximity.badge_label)
                .trim()
                .is_empty()
            && let Some(spool) = self.dtn_spool_summary()
        {
            lines.push(spool);
        }
        if let Some(optical) = self.optical_frontier_summary() {
            lines.push(optical);
        }
        lines
    }

    /// Projects air-gap and mesh posture onto a [`crate::widgets::MobileStatusToastView`].
    #[must_use]
    pub fn status_toast_widget(
        &self,
        safety_sealed: bool,
    ) -> crate::widgets::MobileStatusToastView {
        let mut segments = Vec::new();
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            segments.push(srx_kit::StatusSegment::new(
                1,
                "AIRGAP:LOCAL",
                srx_kit::ToastSeverity::Warn,
            ));
        } else {
            segments.push(srx_kit::StatusSegment::new(
                1,
                "ONLINE",
                srx_kit::ToastSeverity::Pass,
            ));
        }
        if let Some(mesh_label) = self.mesh_badge_label() {
            segments.push(srx_kit::StatusSegment::new(
                2,
                mesh_label,
                srx_kit::ToastSeverity::Info,
            ));
        }
        let mut bar = srx_kit::StatusToastBarModel::new(1, "Posture", segments);
        if self.airgap.egress_tier != EgressTier::AirgapLocal && self.mesh.enabled {
            if let Some(reason) = self.mesh.hold_reason {
                bar.push_toast(srx_kit::ToastItem::new(
                    1,
                    format!("Mesh hold: {reason:?}"),
                    srx_kit::ToastSeverity::Warn,
                    0,
                    0,
                ));
            } else if self.mesh.paused_until_ns.is_some_and(|ns| ns > 0) {
                bar.push_toast(srx_kit::ToastItem::new(
                    2,
                    "Mesh paused",
                    srx_kit::ToastSeverity::Info,
                    0,
                    0,
                ));
            }
        }
        crate::widgets::MobileStatusToastView::from_model("posture-status", &bar, 0, safety_sealed)
    }

    /// Strips ANSI CSI/OSC escapes, controls, and BiDi/invisible chars from Lane B previews.
    pub fn sanitize_lane_b_preview(raw: &str) -> String {
        sanitize_lane_b_display(raw)
    }

    /// Returns the compact DTN spool HUD badge when proximity radio is active outside `AirgapLocal`.
    pub fn dtn_spool_summary(&self) -> Option<String> {
        if self.airgap.egress_tier == EgressTier::AirgapLocal
            || !self.proximity.is_active_posture_valid()
            || !self.proximity.is_dtn_consistent()
        {
            return None;
        }
        self.proximity.dtn_spool_summary()
    }

    /// Returns mandatory sanitized proximity disclosure lines while active outside `AirgapLocal`.
    pub fn proximity_disclosures(&self) -> Vec<String> {
        if self.airgap.egress_tier == EgressTier::AirgapLocal
            || !self.proximity.is_active_posture_valid()
            || !self.proximity.is_dtn_consistent()
        {
            return Vec::new();
        }
        let hostname = Self::sanitize_single_line_badge(&self.proximity.hostname_exposure_warning);
        let power = Self::sanitize_single_line_badge(&self.proximity.controller_power_disclosure);
        let fallback = Self::sanitize_single_line_badge(&self.proximity.oversize_fallback_hint);
        if hostname.trim().is_empty() || power.trim().is_empty() || fallback.trim().is_empty() {
            return Vec::new();
        }
        let mut lines = vec![
            hostname,
            power,
            Self::sanitize_single_line_badge(&format!(
                "TTL remaining: {}s",
                self.proximity.ttl_remaining_secs
            )),
            fallback,
        ];
        if self.proximity.transport_mode.is_some()
            && let Some(summary) = self.dtn_spool_summary()
        {
            lines.push(Self::sanitize_single_line_badge(&summary));
        }
        lines
    }

    /// Encodes posture state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self).map_err(|e| MobileError::Codec(format!("encode posture: {e}")))
    }

    /// Decodes posture state from UTF-8 JSON bytes and enforces the `AirgapLocal` override.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let mut decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode posture: {e}")))?;
        decoded.airgap = Self::sanitize_airgap_view(decoded.airgap);
        if decoded.airgap.egress_tier == EgressTier::AirgapLocal {
            decoded.proximity = ProximitySurfaceView::for_airgap_override();
            decoded.mesh = MeshBannerState::for_airgap_override();
        } else {
            decoded.proximity = Self::sanitize_proximity_view(decoded.proximity);
            decoded.mesh = Self::sanitize_mesh_banner(decoded.mesh);
        }
        if let Some(ref mut frontier) = decoded.optical_frontier {
            if frontier.validate().is_ok() {
                frontier.airgap_enforced = decoded.airgap.egress_tier == EgressTier::AirgapLocal;
            } else {
                decoded.optical_frontier = None;
            }
        }
        Ok(decoded)
    }

    /// Decodes a 17-byte `shulni` binary DTN telemetry frame via `srx-kit`, failing closed.
    pub fn apply_dtn_telemetry_wire(&mut self, raw: &[u8]) -> Result<(), MobileError> {
        let updated = self
            .proximity
            .clone()
            .with_dtn_telemetry_wire(raw)
            .map_err(MobileError::Codec)?;
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            self.proximity = ProximitySurfaceView::for_airgap_override();
        } else {
            self.proximity = Self::sanitize_proximity_view(updated);
        }
        Ok(())
    }

    /// Encodes the active DTN telemetry state into 17 LE bytes (`[0; 17]` under `AirgapLocal`).
    pub fn dtn_telemetry_wire(&self) -> Result<[u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES], MobileError> {
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            return Ok([0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]);
        }
        self.proximity
            .to_dtn_telemetry_wire()
            .map_err(MobileError::Codec)
    }
}

/// Maximum queued offline proximity DTN envelopes inside [`MobileDtnSpoolQueue`].
pub const MOBILE_DTN_MAX_ITEMS: usize = 32;
/// Maximum payload bytes for one queued offline proximity DTN envelope (`256 KiB`).
pub const MOBILE_DTN_MAX_ITEM_BYTES: usize = 256 * 1024;
/// Maximum aggregate payload bytes retained inside [`MobileDtnSpoolQueue`] (`2 MiB`).
pub const MOBILE_DTN_MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Maximum delivery tombstones retained inside [`MobileDtnSpoolQueue`].
pub const MOBILE_DTN_MAX_TOMBSTONES: usize = 256;
/// Maximum offline DTN envelope TTL permitted (`7 days`, matching `srx-collab` and `sn-sys`).
pub const MOBILE_DTN_MAX_TTL_NS: i64 = 7 * 86_400 * 1_000_000_000;
/// Fixed binary wire length for mobile DTN spool telemetry matching `shulni` and `prangri`.
pub const MOBILE_DTN_TELEMETRY_WIRE_BYTES: usize = 17;
/// Binary wire byte for disabled proximity transport.
pub const MOBILE_DTN_WIRE_DISABLED: u8 = 0;
/// Binary wire byte for BLE GATT fallback transport.
pub const MOBILE_DTN_WIRE_GATT: u8 = 1;
/// Binary wire byte for BLE L2CAP CoC fast-path transport.
pub const MOBILE_DTN_WIRE_L2CAP_COC: u8 = 2;

/// One bounded opaque proximity DTN envelope buffered for mobile foreground sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileDtnSpoolItem {
    pub envelope_id: [u8; 16],
    pub payload: Vec<u8>,
    pub expires_ns: i64,
}

/// Fail-closed, bounded mobile offline DTN spool queue (ABI v1 unchanged).
#[derive(Clone, Debug, Default)]
pub struct MobileDtnSpoolQueue {
    items: VecDeque<MobileDtnSpoolItem>,
    seen_ids: BTreeSet<[u8; 16]>,
    tombstones: BTreeSet<[u8; 16]>,
    tombstone_order: VecDeque<[u8; 16]>,
    total_bytes: usize,
}

impl Drop for MobileDtnSpoolQueue {
    fn drop(&mut self) {
        self.clear_on_airgap_or_suspend();
    }
}

impl MobileDtnSpoolQueue {
    /// Enqueues an envelope with `AirgapLocal`, TTL, replay, and memory-cap enforcement.
    pub fn enqueue(
        &mut self,
        item: MobileDtnSpoolItem,
        egress: EgressTier,
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if egress == EgressTier::AirgapLocal {
            return Err(MobileError::Codec(
                "proximity DTN spool disabled under AirgapLocal".to_owned(),
            ));
        }
        if now_ns <= 0 {
            return Err(MobileError::Codec(
                "invalid mobile DTN timestamp".to_owned(),
            ));
        }
        if item.envelope_id == [0u8; 16] {
            return Err(MobileError::Codec("zero mobile DTN envelope id".to_owned()));
        }
        if item.payload.is_empty() {
            return Err(MobileError::Codec("empty mobile DTN payload".to_owned()));
        }
        if self.tombstones.contains(&item.envelope_id) {
            return Err(MobileError::NonceReplayed);
        }
        if item.expires_ns <= now_ns {
            return Err(MobileError::PairingExpired);
        }
        if item.expires_ns.saturating_sub(now_ns) > MOBILE_DTN_MAX_TTL_NS {
            return Err(MobileError::Codec(
                "mobile DTN TTL exceeds maximum 7 days".to_owned(),
            ));
        }
        if self.seen_ids.contains(&item.envelope_id) {
            return Err(MobileError::NonceReplayed);
        }
        if item.payload.len() > MOBILE_DTN_MAX_ITEM_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: item.payload.len(),
            });
        }
        let _ = self.evict_expired(now_ns);
        let next_total = self
            .total_bytes
            .checked_add(item.payload.len())
            .ok_or_else(|| MobileError::Codec("mobile DTN spool size overflow".to_owned()))?;
        if self.items.len() >= MOBILE_DTN_MAX_ITEMS || next_total > MOBILE_DTN_MAX_TOTAL_BYTES {
            return Err(MobileError::Codec("mobile DTN spool full".to_owned()));
        }
        self.seen_ids.insert(item.envelope_id);
        self.total_bytes = next_total;
        self.items.push_back(item);
        Ok(())
    }

    /// Removes expired envelopes and returns the number evicted.
    pub fn evict_expired(&mut self, now_ns: i64) -> usize {
        if now_ns <= 0 {
            return 0;
        }
        let before = self.items.len();
        let mut kept = VecDeque::with_capacity(self.items.len());
        let mut new_total = 0usize;
        for mut item in self.items.drain(..) {
            if item.expires_ns <= now_ns {
                item.payload.zeroize();
                self.seen_ids.remove(&item.envelope_id);
            } else {
                new_total = new_total.saturating_add(item.payload.len());
                kept.push_back(item);
            }
        }
        self.items = kept;
        self.total_bytes = new_total;
        before.saturating_sub(self.items.len())
    }

    /// Returns `(control, bulk)` counts using the `4 KiB` DTN control preemption boundary.
    pub fn control_and_bulk_counts(&self) -> (u32, u32) {
        let mut control = 0u32;
        let mut bulk = 0u32;
        for item in &self.items {
            if item.payload.len() <= 4_096 {
                control = control.saturating_add(1);
            } else {
                bulk = bulk.saturating_add(1);
            }
        }
        (control, bulk)
    }

    /// Zeroizes and drops all buffered payloads on `AirgapLocal` transition or `SuspendNow`.
    pub fn clear_on_airgap_or_suspend(&mut self) {
        for mut item in self.items.drain(..) {
            item.payload.zeroize();
        }
        self.seen_ids.clear();
        self.tombstones.clear();
        self.tombstone_order.clear();
        self.total_bytes = 0;
    }

    /// Zeroizes and removes any buffered envelope matching `envelope_id`, then records a bounded tombstone.
    pub fn mark_tombstoned(&mut self, envelope_id: [u8; 16]) -> bool {
        if envelope_id == [0u8; 16] {
            return false;
        }
        let mut kept = VecDeque::with_capacity(self.items.len());
        let mut new_total = 0usize;
        for mut item in self.items.drain(..) {
            if item.envelope_id == envelope_id {
                item.payload.zeroize();
                self.seen_ids.remove(&envelope_id);
            } else {
                new_total = new_total.saturating_add(item.payload.len());
                kept.push_back(item);
            }
        }
        self.items = kept;
        self.total_bytes = new_total;
        if !self.tombstones.contains(&envelope_id) {
            while self.tombstone_order.len() >= MOBILE_DTN_MAX_TOMBSTONES {
                if let Some(evicted) = self.tombstone_order.pop_front() {
                    self.tombstones.remove(&evicted);
                }
            }
            self.tombstones.insert(envelope_id);
            self.tombstone_order.push_back(envelope_id);
        }
        true
    }

    /// Returns the number of recorded delivery tombstones.
    pub fn tombstone_count(&self) -> u32 {
        u32::try_from(self.tombstones.len()).unwrap_or(u32::MAX)
    }

    /// Evicts expired envelopes and pops the earliest `Control` (`<= 4 KiB`) item ahead of `Bulk`.
    pub fn pop_next_prioritized(&mut self, now_ns: i64) -> Option<MobileDtnSpoolItem> {
        if now_ns <= 0 {
            return None;
        }
        let _ = self.evict_expired(now_ns);
        let idx = self
            .items
            .iter()
            .position(|item| item.payload.len() <= 4_096)
            .or((!self.items.is_empty()).then_some(0))?;
        let item = self.items.remove(idx)?;
        self.total_bytes = self.total_bytes.saturating_sub(item.payload.len());
        self.seen_ids.remove(&item.envelope_id);
        Some(item)
    }

    /// Attaches live spool telemetry onto a [`ProximitySurfaceView`] (fail-closed when inactive).
    pub fn to_surface_view(
        &self,
        active: &ProximitySurfaceView,
        transport: &str,
    ) -> ProximitySurfaceView {
        let (control, bulk) = self.control_and_bulk_counts();
        let queued = u32::try_from(self.items.len()).unwrap_or(u32::MAX);
        active.clone().with_dtn_telemetry(
            Some(transport.to_owned()),
            queued,
            control,
            bulk,
            self.tombstone_count(),
        )
    }

    /// Encodes spool telemetry into the canonical 17-byte LE format shared across the Trinity.
    pub fn encode_telemetry_wire(
        &self,
        egress: EgressTier,
        radio_active: bool,
        transport: Option<&str>,
    ) -> Result<[u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES], MobileError> {
        if egress == EgressTier::AirgapLocal || !radio_active {
            return Ok([0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]);
        }
        let normalized = transport.map(|s| s.trim().to_ascii_lowercase());
        let mode = match normalized.as_deref() {
            None | Some("") | Some("disabled") => {
                return Ok([0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]);
            }
            Some("gatt") => MOBILE_DTN_WIRE_GATT,
            Some("l2cap_coc") | Some("l2cap") => MOBILE_DTN_WIRE_L2CAP_COC,
            Some(_) => {
                return Err(MobileError::Codec(
                    "unknown mobile DTN transport mode".to_owned(),
                ));
            }
        };
        let (control, bulk) = self.control_and_bulk_counts();
        let queued = u32::try_from(self.items.len()).unwrap_or(u32::MAX);
        let tombstones = self.tombstone_count();
        let mut out = [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES];
        out[0] = mode;
        out[1..5].copy_from_slice(&queued.to_le_bytes());
        out[5..9].copy_from_slice(&control.to_le_bytes());
        out[9..13].copy_from_slice(&bulk.to_le_bytes());
        out[13..17].copy_from_slice(&tombstones.to_le_bytes());
        Ok(out)
    }

    /// Returns the number of buffered envelopes.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when no envelopes are buffered.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns aggregate buffered payload bytes.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Evicts expired envelopes and drains all remaining items in FIFO order.
    pub fn drain_ready(&mut self, now_ns: i64) -> Vec<MobileDtnSpoolItem> {
        let _ = self.evict_expired(now_ns);
        self.total_bytes = 0;
        self.seen_ids.clear();
        self.items.drain(..).collect()
    }
}

/// Bounded, sanitized plugin inventory and fail-closed `UiSlotTree` state for mobile hosts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobilePluginState {
    safe_mode: bool,
    plugins: Vec<PluginSummaryDto>,
    slots: Vec<MobilePluginSlotView>,
    rejected_slot_count: u32,
}

impl MobilePluginState {
    fn scrub_text(raw: &str) -> String {
        let cleaned = sanitize_lane_b_display(raw);
        LinearSecretMatcher::new().redact(&cleaned).0
    }

    /// Replaces the mirrored plugin summary list and validated `UiSlotTree` views.
    pub fn sync(
        &mut self,
        safe_mode: bool,
        mut plugins: Vec<PluginSummaryDto>,
        slots: Vec<UiSlotTree>,
    ) -> (usize, usize, u32) {
        plugins.truncate(MAX_MOBILE_PLUGINS);
        for p in &mut plugins {
            p.plugin_id = Self::scrub_text(&p.plugin_id);
            p.scope = Self::scrub_text(&p.scope);
            p.license_spdx = Self::scrub_text(&p.license_spdx);
            p.source_uri = Self::scrub_text(&p.source_uri);
        }

        let mut accepted = Vec::new();
        let mut rejected_slot_count: u32 = 0;
        for tree in slots {
            if accepted.len() >= MAX_MOBILE_PLUGIN_SLOTS {
                rejected_slot_count = rejected_slot_count.saturating_add(1);
                continue;
            }
            match srx_kit::render_ui_slot_tree_plain(&tree) {
                Ok(raw_lines) => {
                    let lines = raw_lines
                        .into_iter()
                        .take(MAX_MOBILE_SLOT_LINES)
                        .map(|line| Self::scrub_text(&line))
                        .collect();
                    accepted.push(MobilePluginSlotView {
                        plugin_id: Self::scrub_text(&tree.plugin_id),
                        slot_id: Self::scrub_text(&tree.slot_id),
                        title: Self::scrub_text(&tree.title),
                        lines,
                    });
                }
                Err(_) => {
                    rejected_slot_count = rejected_slot_count.saturating_add(1);
                }
            }
        }

        self.safe_mode = safe_mode;
        self.plugins = plugins;
        self.slots = accepted;
        self.rejected_slot_count = rejected_slot_count;
        (
            self.plugins.len(),
            self.slots.len(),
            self.rejected_slot_count,
        )
    }

    /// Returns a cloned snapshot of the sanitized plugin inventory and validated slots.
    pub fn snapshot(&self) -> MobilePluginSnapshot {
        MobilePluginSnapshot {
            safe_mode: self.safe_mode,
            plugins: self.plugins.clone(),
            slots: self.slots.clone(),
            rejected_slot_count: self.rejected_slot_count,
        }
    }

    /// Builds a surface-specific approval plan enforcing biometric and TV-kiosk invariants.
    pub fn plan_approval(
        prompt: &PluginApprovalPrompt,
        surface: SurfaceKind,
        voice_origin: bool,
    ) -> Result<PluginApprovalSurfacePlan, MobileError> {
        if prompt.plugin_id.trim().is_empty() || prompt.bundle_cas_digest.trim().is_empty() {
            return Err(MobileError::BlastRadiusMissing);
        }
        Ok(srx_kit::plan_plugin_approval_for_surface(
            prompt,
            surface,
            voice_origin,
        ))
    }
}

/// Hard upper bound for Thread Hub entries synchronized on mobile surfaces.
pub const MAX_MOBILE_THREADS: usize = 64;

/// Compact Thread Hub summary synced across Desktop, Web, TUI, iOS, and Android (`FF-189`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileThreadSummary {
    pub id: String,
    pub title: String,
    pub provider: String,
    pub model: String,
    pub env_mode: String,
    pub turn_count: u32,
    pub queued_count: u32,
}

const MOBILE_T3_PROVIDERS: [&str; 7] = [
    "claude",
    "codex",
    "opencode",
    "cursor",
    "grok",
    "antigravity",
    "local",
];

/// Headless pure-Rust Thread Hub & T3 Code control-plane state for mobile clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileThreadHubState {
    pub threads: Vec<MobileThreadSummary>,
    pub active_thread_id: Option<String>,
    pub pending_device_approvals: usize,
    pub default_provider: String,
    pub default_env_mode: String,
    pub default_prompt_delivery: String,
    pub auto_checkpoint_per_turn: bool,
    pub default_pr_base_branch: String,
    pub control_plane_port: u16,
    pub control_plane_port_offset: u16,
    pub require_approval_for_new_devices: bool,
    pub t3_untrusted_hooks_blocked: bool,
    pub show_byo_quota_telemetry: bool,
    pub roam_start_app: String,
    pub roam_chat_mode_default: String,
    pub roam_transcript_detail_level: u8,
    pub roam_text_zoom_pct: u16,
    pub roam_show_all_things: bool,
    pub roam_place_inherit_default: bool,
    pub roam_public_hosts: Vec<String>,
    pub roam_a2a_enabled: bool,
    pub roam_canvas_follow_enabled: bool,
    pub roam_widgets_sandbox_only: bool,
    pub roam_backup_target: String,
    pub roam_onboarding_completed: bool,
    pub provider_filter: String,
}

impl Default for MobileThreadHubState {
    fn default() -> Self {
        Self {
            threads: Vec::new(),
            active_thread_id: None,
            pending_device_approvals: 0,
            default_provider: "claude".to_owned(),
            default_env_mode: "worktree".to_owned(),
            default_prompt_delivery: "steer".to_owned(),
            auto_checkpoint_per_turn: true,
            default_pr_base_branch: "main".to_owned(),
            control_plane_port: 3773,
            control_plane_port_offset: 0,
            require_approval_for_new_devices: true,
            t3_untrusted_hooks_blocked: true,
            show_byo_quota_telemetry: true,
            roam_start_app: "home".to_owned(),
            roam_chat_mode_default: "auto".to_owned(),
            roam_transcript_detail_level: 2,
            roam_text_zoom_pct: 100,
            roam_show_all_things: false,
            roam_place_inherit_default: true,
            roam_public_hosts: Vec::new(),
            roam_a2a_enabled: false,
            roam_canvas_follow_enabled: true,
            roam_widgets_sandbox_only: true,
            roam_backup_target: "disabled".to_owned(),
            roam_onboarding_completed: false,
            provider_filter: "all".to_owned(),
        }
    }
}

impl MobileThreadHubState {
    /// Projects pending thread/device alerts onto a [`crate::widgets::MobileNotificationCenterView`].
    #[must_use]
    pub fn notification_center_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileNotificationCenterView {
        let mut inbox = srx_kit::NotificationCenterModel::new(1, "Thread Alerts");
        if self.pending_device_approvals > 0 {
            inbox.push(srx_kit::NotificationEntry::new(
                1,
                srx_kit::ToastSeverity::Warn,
                "Pending Devices",
                format!("{} awaiting approval", self.pending_device_approvals),
                0,
            ));
        } else {
            inbox.push(
                srx_kit::NotificationEntry::new(
                    1,
                    srx_kit::ToastSeverity::Pass,
                    "Threads Nominal",
                    format!("{} active threads", self.threads.len()),
                    0,
                )
                .with_read(true),
            );
        }
        crate::widgets::MobileNotificationCenterView::from_model(
            "thread-hub-notifications",
            &inbox,
            max_rows,
            form,
        )
    }

    /// Replaces thread summaries bounded to [`MAX_MOBILE_THREADS`] while preserving a valid selection.
    pub fn sync_threads(&mut self, mut incoming: Vec<MobileThreadSummary>) {
        incoming.truncate(MAX_MOBILE_THREADS);
        self.threads = incoming;
        if let Some(id) = &self.active_thread_id
            && !self.threads.iter().any(|t| &t.id == id)
        {
            self.active_thread_id = None;
        }
        if self.active_thread_id.is_none() {
            self.active_thread_id = self.threads.first().map(|t| t.id.clone());
        }
    }

    /// Updates the pending unapproved device counter surfaced on mobile badges.
    pub fn set_pending_device_approvals(&mut self, count: usize) {
        self.pending_device_approvals = count;
    }

    /// Selects an active thread by ID if present.
    pub fn select_thread(&mut self, id: &str) -> bool {
        if self.threads.iter().any(|t| t.id == id) {
            self.active_thread_id = Some(id.to_owned());
            true
        } else {
            false
        }
    }

    /// Cycles the default Thread Hub provider through the T3 Code roster.
    pub fn cycle_default_provider(&mut self) -> &str {
        let idx = MOBILE_T3_PROVIDERS
            .iter()
            .position(|&p| p == self.default_provider.as_str())
            .unwrap_or(0);
        self.default_provider =
            MOBILE_T3_PROVIDERS[(idx + 1) % MOBILE_T3_PROVIDERS.len()].to_owned();
        self.default_provider.as_str()
    }

    /// Toggles default prompt delivery between `steer` and `queue`.
    pub fn toggle_prompt_delivery(&mut self) -> &str {
        self.default_prompt_delivery = if self.default_prompt_delivery == "steer" {
            "queue".to_owned()
        } else {
            "steer".to_owned()
        };
        self.default_prompt_delivery.as_str()
    }

    /// Toggles default thread environment mode between `worktree` and `local`.
    pub fn toggle_env_mode(&mut self) -> &str {
        self.default_env_mode = if self.default_env_mode == "worktree" {
            "local".to_owned()
        } else {
            "worktree".to_owned()
        };
        self.default_env_mode.as_str()
    }

    /// Projects default thread environment mode onto a [`crate::widgets::MobileSegmentedControlView`].
    #[must_use]
    pub fn env_mode_segmented_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileSegmentedControlView {
        let selected = usize::from(self.default_env_mode == "local");
        let model = srx_kit::SegmentedControlModel::new(
            1,
            "Env Mode",
            vec![
                srx_kit::SegmentItem::new(1, "worktree"),
                srx_kit::SegmentItem::new(2, "local"),
            ],
        )
        .with_selected(selected);
        crate::widgets::MobileSegmentedControlView::from_model("thread-hub-env-mode", &model, form)
    }

    /// Toggles automatic per-turn checkpoint creation and returns the new value.
    pub fn toggle_auto_checkpoint(&mut self) -> bool {
        self.auto_checkpoint_per_turn = !self.auto_checkpoint_per_turn;
        self.auto_checkpoint_per_turn
    }

    /// Returns the effective control-plane port, defaulting base port `0` to `3773`.
    pub fn effective_control_plane_port(&self) -> u16 {
        let base = if self.control_plane_port == 0 {
            3773
        } else {
            self.control_plane_port
        };
        base.saturating_add(self.control_plane_port_offset)
    }

    /// Sets the bounded control-plane port offset (clamped to `0..=1000`).
    pub fn set_port_offset(&mut self, offset: u16) {
        self.control_plane_port_offset = offset.min(1_000);
    }

    /// Sets the active provider filter (`all` or a known provider slug).
    pub fn set_provider_filter(&mut self, filter: &str) {
        let normalized = filter.trim().to_ascii_lowercase();
        if normalized == "all" || MOBILE_T3_PROVIDERS.contains(&normalized.as_str()) {
            self.provider_filter = normalized;
        } else {
            self.provider_filter = "all".to_owned();
        }
    }

    /// Projects provider filter options onto a [`crate::widgets::MobileChipGroupView`].
    #[must_use]
    pub fn provider_chips_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileChipGroupView {
        let chips = ["all", "claude", "codex", "gemini"]
            .into_iter()
            .enumerate()
            .map(|(idx, p)| {
                srx_kit::ChipItem::new((idx + 1) as u64, p).with_selected(self.provider_filter == p)
            })
            .collect();
        let model = srx_kit::ChipGroupModel::new(1, "Providers", chips, false);
        crate::widgets::MobileChipGroupView::from_model("thread-provider-chips", &model, form)
    }

    /// Projects thread quick actions onto a [`crate::widgets::MobileContextMenuView`].
    #[must_use]
    pub fn context_menu_widget(
        &self,
        safety_sealed: bool,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileContextMenuView {
        let model = srx_kit::ContextMenuModel::new(
            1,
            "Thread Actions",
            vec![
                srx_kit::MenuItem::action(1, "Open Thread"),
                srx_kit::MenuItem::action(2, "Toggle Auto-Checkpoint"),
                srx_kit::MenuItem::separator(3),
                srx_kit::MenuItem::action(4, "Switch Env Mode"),
            ],
            0,
            0,
            !form.is_read_only(),
        );
        crate::widgets::MobileContextMenuView::from_model(
            "thread-context-menu",
            &model,
            safety_sealed,
            form,
        )
    }

    /// Returns threads matching the active provider filter.
    pub fn filtered_threads(&self) -> Vec<&MobileThreadSummary> {
        self.threads
            .iter()
            .filter(|t| self.provider_filter == "all" || t.provider == self.provider_filter)
            .collect()
    }

    /// Projects filtered threads onto a [`crate::widgets::MobileDataTableView`].
    #[must_use]
    pub fn data_table_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileDataTableView {
        let cols = vec![
            srx_kit::TableColumn::new(1, "Title", 24),
            srx_kit::TableColumn::new(2, "Provider", 14),
            srx_kit::TableColumn::new(3, "Model", 20),
            srx_kit::TableColumn::new(4, "Turns", 8),
            srx_kit::TableColumn::new(5, "Queued", 8),
        ];
        let rows: Vec<srx_kit::TableRow> = self
            .filtered_threads()
            .into_iter()
            .enumerate()
            .map(|(idx, t)| {
                srx_kit::TableRow::new(
                    idx as u64 + 1,
                    vec![
                        t.title.clone(),
                        t.provider.clone(),
                        t.model.clone(),
                        t.turn_count.to_string(),
                        t.queued_count.to_string(),
                    ],
                )
            })
            .collect();
        let table = srx_kit::DataTableModel::new(1, "Threads", cols, rows);
        crate::widgets::MobileDataTableView::from_model("thread-hub", &table, max_rows, form)
    }
}

// ---------------------------------------------------------------------------
// Clean-room Zed Delta mobile companion hub (zero C-ABI changes)
// ---------------------------------------------------------------------------

/// Maximum causal provenance operations cached on mobile.
pub const MAX_MOBILE_DELTA_OPS: usize = 64;
/// Maximum virtual worktrees cached on mobile.
pub const MAX_MOBILE_DELTA_WORKTREES: usize = 32;
/// Maximum anchored review comments cached on mobile.
pub const MAX_MOBILE_DELTA_COMMENTS: usize = 64;

/// Sanitized causal provenance op surfaced on phone/tablet companion views.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaOp {
    pub op_id: u64,
    pub worktree_id: String,
    pub author_label: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub summary: String,
}

/// Sanitized virtual worktree summary surfaced on phone/tablet companion views.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaWorktree {
    pub id: String,
    pub name: String,
    pub head_op_id: u64,
    pub thread_id: String,
}

/// Sanitized line-anchored review comment or staged mobile draft.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaComment {
    pub id: u64,
    pub file_path: String,
    pub line_1based: u32,
    pub author: String,
    pub body: String,
    pub resolved: bool,
}

/// Companion Zed Delta state keeping the frozen 8-symbol `srx_mobile.h` C-ABI unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaHubState {
    pub active_worktree_id: String,
    pub ops: Vec<MobileDeltaOp>,
    pub worktrees: Vec<MobileDeltaWorktree>,
    pub comments: Vec<MobileDeltaComment>,
    pub comment_drafts: Vec<MobileDeltaComment>,
    next_draft_id: u64,
}

impl MobileDeltaHubState {
    /// Syncs a sanitized [`srx_proto::DeltaSnapshotResp`] bounded to mobile caps.
    pub fn sync_snapshot(&mut self, snap: &srx_proto::DeltaSnapshotResp) {
        self.active_worktree_id =
            MobilePostureState::sanitize_lane_b_preview(&snap.active_worktree_id);
        self.worktrees = snap
            .worktrees
            .iter()
            .take(MAX_MOBILE_DELTA_WORKTREES)
            .map(|wt| MobileDeltaWorktree {
                id: MobilePostureState::sanitize_lane_b_preview(&wt.id),
                name: MobilePostureState::sanitize_lane_b_preview(&wt.name),
                head_op_id: wt.head_op_id,
                thread_id: MobilePostureState::sanitize_lane_b_preview(&wt.thread_id),
            })
            .collect();
        self.ops = snap
            .ops
            .iter()
            .rev()
            .take(MAX_MOBILE_DELTA_OPS)
            .rev()
            .map(|op| MobileDeltaOp {
                op_id: op.op_id,
                worktree_id: MobilePostureState::sanitize_lane_b_preview(&op.worktree_id),
                author_label: MobilePostureState::sanitize_lane_b_preview(&op.author_label),
                file_path: MobilePostureState::sanitize_lane_b_preview(&op.file_path),
                line_start: op.line_start,
                line_end: op.line_end,
                summary: MobilePostureState::sanitize_lane_b_preview(&op.summary),
            })
            .collect();
        self.comments = snap
            .comments
            .iter()
            .take(MAX_MOBILE_DELTA_COMMENTS)
            .map(|c| MobileDeltaComment {
                id: c.id,
                file_path: MobilePostureState::sanitize_lane_b_preview(&c.file_path),
                line_1based: u32::try_from(c.line_1based).unwrap_or(u32::MAX),
                author: MobilePostureState::sanitize_lane_b_preview(&c.author),
                body: MobilePostureState::sanitize_lane_b_preview(&c.body),
                resolved: c.resolved,
            })
            .collect();
    }

    /// Selects an active virtual worktree if present in the synced snapshot.
    pub fn select_worktree(&mut self, id: &str) -> bool {
        if self.worktrees.iter().any(|w| w.id == id) {
            self.active_worktree_id = id.to_owned();
            true
        } else {
            false
        }
    }

    /// Stages an offline line-anchored review comment draft (refused on TV kiosks).
    pub fn stage_comment_draft(
        &mut self,
        file: &str,
        line: u32,
        body: &str,
        kiosk_tv: bool,
    ) -> Result<usize, MobileError> {
        if kiosk_tv {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        if file.is_empty() || line == 0 || self.comment_drafts.len() >= MAX_MOBILE_DELTA_COMMENTS {
            return Err(MobileError::Codec(
                "invalid mobile Delta comment draft".to_owned(),
            ));
        }
        let clean_body = MobilePostureState::sanitize_lane_b_preview(body);
        if clean_body.is_empty() {
            return Err(MobileError::Codec(
                "empty mobile Delta comment draft".to_owned(),
            ));
        }
        self.next_draft_id = self.next_draft_id.saturating_add(1);
        self.comment_drafts.push(MobileDeltaComment {
            id: self.next_draft_id,
            file_path: MobilePostureState::sanitize_lane_b_preview(file),
            line_1based: line,
            author: "mobile".to_owned(),
            body: clean_body,
            resolved: false,
        });
        Ok(self.comment_drafts.len())
    }

    /// Validates a self-hosted `srx://thread/<id>?relay=<url>` link, refusing proprietary clouds and SSRF targets.
    pub fn validate_share_link(link: &str) -> Result<(String, String), MobileError> {
        let trimmed = link.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return Err(MobileError::Codec("invalid Delta share link".to_owned()));
        }
        let Some(rest) = trimmed.strip_prefix("srx://thread/") else {
            return Err(MobileError::Codec(
                "share link must use srx://thread/ scheme".to_owned(),
            ));
        };
        let Some((thread_id, relay_url)) = rest.split_once("?relay=") else {
            return Err(MobileError::Codec(
                "share link missing ?relay= parameter".to_owned(),
            ));
        };
        if thread_id.is_empty()
            || thread_id.len() > 128
            || thread_id == "."
            || thread_id == ".."
            || thread_id.contains("..")
            || !thread_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(MobileError::Codec(
                "invalid thread ID in share link".to_owned(),
            ));
        }
        let validated = srx_policy::validate_relay_authority(relay_url)
            .map_err(|err| MobileError::Codec(err.to_string()))?;
        Ok((thread_id.to_owned(), validated.canonical_url))
    }
}

/// Maximum file sections stored inside [`MobileDiffTriageState`].
pub const MAX_MOBILE_DIFF_SECTIONS: usize = 128;
/// Maximum lines stored inside one [`MobileDiffSection`].
pub const MAX_MOBILE_DIFF_LINES_PER_SECTION: usize = 400;
/// Maximum steps stored inside [`MobilePlanChecklistState`].
pub const MAX_MOBILE_PLAN_STEPS: usize = 128;

/// One risk-classified unified diff section for mobile and tablet review.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileDiffSection {
    pub path: String,
    pub risk_label: String,
    pub folded: bool,
    pub lines: Vec<String>,
}

impl Default for MobileDiffSection {
    fn default() -> Self {
        Self {
            path: String::new(),
            risk_label: srx_kit::DiffHunkRisk::Normal.label().to_owned(),
            folded: false,
            lines: Vec::new(),
        }
    }
}

impl MobileDiffSection {
    /// Recomputes the canonical [`srx_kit::DiffHunkRisk`] for this section.
    #[must_use]
    pub fn risk(&self) -> srx_kit::DiffHunkRisk {
        let joined = self.lines.join("\n");
        srx_kit::classify_hunk_risk(&self.path, &joined)
    }
}

/// Risk-sorted diff triage state with automatic boilerplate folding.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileDiffTriageState {
    pub sections: Vec<MobileDiffSection>,
    pub truncated: bool,
}

impl MobileDiffTriageState {
    /// Projects split diff layout ratio onto a [`crate::widgets::MobileSplitDividerView`].
    #[must_use]
    pub fn split_divider_widget(
        &self,
        ratio_bp: u16,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileSplitDividerView {
        let model = srx_kit::SplitDividerModel::new(
            1,
            "Diff Split",
            srx_kit::SplitTabOrientation::Row,
            ratio_bp,
            4,
        );
        crate::widgets::MobileSplitDividerView::from_model("diff-split-divider", &model, form)
    }

    /// Parses a unified diff, scrubs Lane B text, classifies risk, and auto-folds boilerplate.
    #[must_use]
    pub fn from_unified_diff(diff_utf8: &str) -> Self {
        let mut raw_sections: Vec<(String, Vec<String>)> = Vec::new();
        let mut cur_path = "diff".to_owned();
        let mut cur_lines: Vec<String> = Vec::new();
        let mut truncated = false;

        for line in diff_utf8.lines() {
            if let Some(rest) = line.strip_prefix("diff --git ") {
                if !cur_lines.is_empty() {
                    if raw_sections.len() < MAX_MOBILE_DIFF_SECTIONS {
                        raw_sections.push((
                            std::mem::take(&mut cur_path),
                            std::mem::take(&mut cur_lines),
                        ));
                    } else {
                        truncated = true;
                        cur_lines.clear();
                    }
                }
                let next_path = rest
                    .split_once(" b/")
                    .map(|(_, b)| b.trim())
                    .unwrap_or_else(|| rest.trim());
                cur_path = MobilePostureState::sanitize_lane_b_preview(next_path);
                if cur_lines.len() < MAX_MOBILE_DIFF_LINES_PER_SECTION {
                    cur_lines.push(MobilePostureState::sanitize_lane_b_preview(line));
                } else {
                    truncated = true;
                }
            } else {
                if cur_path == "diff"
                    && let Some(path) = line.strip_prefix("+++ b/")
                {
                    let clean = MobilePostureState::sanitize_lane_b_preview(path.trim());
                    if !clean.is_empty() {
                        cur_path = clean;
                    }
                }
                if cur_lines.len() < MAX_MOBILE_DIFF_LINES_PER_SECTION {
                    cur_lines.push(MobilePostureState::sanitize_lane_b_preview(line));
                } else {
                    truncated = true;
                }
            }
        }
        if !cur_lines.is_empty() {
            if raw_sections.len() < MAX_MOBILE_DIFF_SECTIONS {
                raw_sections.push((cur_path, cur_lines));
            } else {
                truncated = true;
            }
        }

        let mut sections: Vec<MobileDiffSection> = raw_sections
            .into_iter()
            .map(|(path, lines)| {
                let joined = lines.join("\n");
                let risk = srx_kit::classify_hunk_risk(&path, &joined);
                MobileDiffSection {
                    path,
                    risk_label: risk.label().to_owned(),
                    folded: risk == srx_kit::DiffHunkRisk::Boilerplate,
                    lines,
                }
            })
            .collect();
        sections.sort_by_key(MobileDiffSection::risk);
        Self {
            sections,
            truncated,
        }
    }

    /// Returns `(high, normal, boilerplate)` section counts.
    #[must_use]
    pub fn risk_counts(&self) -> (usize, usize, usize) {
        let mut high = 0usize;
        let mut normal = 0usize;
        let mut boilerplate = 0usize;
        for section in &self.sections {
            match section.risk() {
                srx_kit::DiffHunkRisk::High => high += 1,
                srx_kit::DiffHunkRisk::Normal => normal += 1,
                srx_kit::DiffHunkRisk::Boilerplate => boilerplate += 1,
            }
        }
        (high, normal, boilerplate)
    }

    /// Toggles the folded state for `index` and returns the new state.
    pub fn toggle_fold(&mut self, index: usize) -> bool {
        let Some(section) = self.sections.get_mut(index) else {
            return false;
        };
        section.folded = !section.folded;
        section.folded
    }

    /// Expands all diff sections.
    pub fn expand_all(&mut self) {
        for section in &mut self.sections {
            section.folded = false;
        }
    }

    /// Folds all boilerplate diff sections.
    pub fn fold_boilerplate(&mut self) {
        for section in &mut self.sections {
            if section.risk() == srx_kit::DiffHunkRisk::Boilerplate {
                section.folded = true;
            }
        }
    }

    /// Encodes diff triage state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self).map_err(|e| MobileError::Codec(format!("encode diff triage: {e}")))
    }

    /// Decodes diff triage state from JSON, sanitizes strings, and recomputes risk labels.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let mut decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode diff triage: {e}")))?;
        if decoded.sections.len() > MAX_MOBILE_DIFF_SECTIONS {
            decoded.sections.truncate(MAX_MOBILE_DIFF_SECTIONS);
            decoded.truncated = true;
        }
        for section in &mut decoded.sections {
            section.path = MobilePostureState::sanitize_lane_b_preview(&section.path);
            if section.lines.len() > MAX_MOBILE_DIFF_LINES_PER_SECTION {
                section.lines.truncate(MAX_MOBILE_DIFF_LINES_PER_SECTION);
                decoded.truncated = true;
            }
            for line in &mut section.lines {
                *line = MobilePostureState::sanitize_lane_b_preview(line);
            }
            let risk = section.risk();
            section.risk_label = risk.label().to_owned();
        }
        decoded.sections.sort_by_key(MobileDiffSection::risk);
        Ok(decoded)
    }

    /// Projects risk-sorted diff sections onto a [`crate::widgets::MobileAccordionView`].
    #[must_use]
    pub fn accordion_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileAccordionView {
        let sections: Vec<srx_kit::AccordionSection> = self
            .sections
            .iter()
            .enumerate()
            .map(|(idx, sec)| {
                let title = format!("[{}] {}", sec.risk_label, sec.path);
                let body = sec
                    .lines
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n");
                srx_kit::AccordionSection::new(idx as u64 + 1, title, body, !sec.folded)
            })
            .collect();
        let model = srx_kit::AccordionGroupModel::new(1, "Diff Triage", sections, true);
        crate::widgets::MobileAccordionView::from_model("diff-triage", &model, form)
    }

    /// Projects diff triage sections onto a [`crate::widgets::MobileLogStreamView`].
    #[must_use]
    pub fn log_stream_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileLogStreamView {
        let mut model = srx_kit::LogStreamViewerModel::new(1, "Diff Triage Events");
        for (idx, sec) in self.sections.iter().enumerate() {
            let level = match sec.risk() {
                srx_kit::DiffHunkRisk::High => srx_kit::LogLevel::Warn,
                srx_kit::DiffHunkRisk::Normal => srx_kit::LogLevel::Info,
                srx_kit::DiffHunkRisk::Boilerplate => srx_kit::LogLevel::Trace,
            };
            model.push_entry(srx_kit::LogEntry::new(
                idx as u64 + 1,
                idx as u64,
                level,
                &sec.path,
                format!("{} lines ({})", sec.lines.len(), sec.risk_label),
            ));
        }
        crate::widgets::MobileLogStreamView::from_model("diff-triage-log", &model, max_rows, form)
    }
}

/// Ambient token, USD spend, and circuit-breaker status mirrored to companion surfaces.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileAmbientUsageState {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_usd_micros: u64,
    pub task_usd_cap_micros: u64,
    pub breaker_state: String,
    pub badge_label: String,
    pub alert: bool,
}

impl MobileAmbientUsageState {
    /// Projects token usage breakdown onto a [`crate::widgets::MobileMetricBarChartView`].
    #[must_use]
    pub fn metric_bar_chart_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileMetricBarChartView {
        let model = srx_kit::MetricBarChartModel::new(
            1,
            "Token Usage",
            vec![
                srx_kit::ChartBar::new(
                    1,
                    "Prompt",
                    self.prompt_tokens,
                    srx_kit::ToastSeverity::Info,
                ),
                srx_kit::ChartBar::new(
                    2,
                    "Completion",
                    self.completion_tokens,
                    srx_kit::ToastSeverity::Pass,
                ),
            ],
        )
        .with_unit(" tok");
        crate::widgets::MobileMetricBarChartView::from_model("ambient-usage-chart", &model, form)
    }

    /// Projects spend ratio against the task cap onto a [`crate::widgets::MobileMeterGaugeView`].
    #[must_use]
    pub fn meter_gauge_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileMeterGaugeView {
        let cap = self.task_usd_cap_micros.max(1);
        let pct = i64::try_from((self.total_usd_micros.min(cap) * 100) / cap).unwrap_or(100);
        let model = srx_kit::MeterGaugeModel::new(1, "Budget Utilization", 0, 100, pct)
            .with_unit("%")
            .with_thresholds(60, 85, 0);
        crate::widgets::MobileMeterGaugeView::from_model("ambient-budget-meter", &model, form)
    }

    /// Projects ambient telemetry onto a [`crate::widgets::MobileRadialGaugeStripView`].
    #[must_use]
    pub fn radial_gauge_strip_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileRadialGaugeStripView {
        let cap = self.task_usd_cap_micros.max(1);
        let pct =
            u8::try_from(((self.total_usd_micros.min(cap) * 100) / cap).min(100)).unwrap_or(100);
        let model = srx_kit::RadialGaugeStripModel::new(
            1,
            "Ambient Gauges",
            vec![srx_kit::GaugeMetric::new(
                1,
                format!("{pct}%"),
                "Budget",
                &self.breaker_state,
                pct,
                if pct < 85 {
                    srx_kit::GaugeTone::Ok
                } else {
                    srx_kit::GaugeTone::Warn
                },
            )],
        );
        crate::widgets::MobileRadialGaugeStripView::from_model(
            "ambient-radial-gauges",
            &model,
            form,
        )
    }

    /// Formats a sanitized ambient usage state from raw telemetry values.
    #[must_use]
    pub fn from_usage(
        prompt_tokens: u64,
        completion_tokens: u64,
        total_usd_micros: u64,
        task_usd_cap_micros: u64,
        breaker_state: &str,
    ) -> Self {
        let clean_breaker = MobilePostureState::sanitize_lane_b_preview(breaker_state);
        let (badge_label, alert) = srx_kit::format_ambient_usage_badge(
            prompt_tokens,
            completion_tokens,
            total_usd_micros,
            task_usd_cap_micros,
            &clean_breaker,
        );
        Self {
            prompt_tokens,
            completion_tokens,
            total_usd_micros,
            task_usd_cap_micros,
            breaker_state: clean_breaker,
            badge_label,
            alert,
        }
    }

    /// Builds ambient usage state directly from a daemon [`srx_proto::UsageSummaryResp`].
    #[must_use]
    pub fn from_usage_resp(resp: &srx_proto::UsageSummaryResp) -> Self {
        Self::from_usage(
            resp.prompt_tokens,
            resp.completion_tokens,
            resp.total_usd_micros,
            resp.task_usd_cap_micros,
            &resp.circuit_breaker_state,
        )
    }

    /// Encodes ambient usage state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self)
            .map_err(|e| MobileError::Codec(format!("encode ambient usage: {e}")))
    }

    /// Packs ambient usage chips onto a [`crate::widgets::MobileOverflowBarView`] snapshot.
    #[must_use]
    pub fn overflow_bar_widget(&self, budget_px: u32) -> crate::widgets::MobileOverflowBarView {
        let items = [
            srx_kit::OverflowBarItem {
                id: "usage-badge",
                min_width_px: 120,
                priority: 0,
            },
            srx_kit::OverflowBarItem {
                id: "usage-tokens",
                min_width_px: 110,
                priority: 1,
            },
            srx_kit::OverflowBarItem {
                id: "usage-breaker",
                min_width_px: 96,
                priority: 2,
            },
        ];
        crate::widgets::MobileOverflowBarView::pack("ambient-usage", budget_px, 6, &items)
    }

    /// Projects ambient usage telemetry onto a [`crate::widgets::MobileKpiStatCardView`].
    #[must_use]
    pub fn kpi_stat_card_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileKpiStatCardView {
        let severity = if self.alert {
            srx_kit::ToastSeverity::Warn
        } else {
            srx_kit::ToastSeverity::Pass
        };
        let spent_cents = self.total_usd_micros / 10_000;
        let ratio_bps = if self.task_usd_cap_micros > 0 {
            u16::try_from(
                self.total_usd_micros
                    .saturating_mul(10_000)
                    .checked_div(self.task_usd_cap_micros)
                    .unwrap_or(0)
                    .min(10_000),
            )
            .unwrap_or(10_000)
        } else {
            0
        };
        let mut model =
            srx_kit::KpiStatCardModel::new(1, "Usage Spend", spent_cents.to_string(), severity)
                .with_unit("c");
        model.push_sample(ratio_bps);
        crate::widgets::MobileKpiStatCardView::from_model("ambient-usage-kpi", &model, form)
    }

    /// Decodes ambient usage state from JSON and recomputes `badge_label` and `alert`.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode ambient usage: {e}")))?;
        Ok(Self::from_usage(
            decoded.prompt_tokens,
            decoded.completion_tokens,
            decoded.total_usd_micros,
            decoded.task_usd_cap_micros,
            &decoded.breaker_state,
        ))
    }
}

/// One selectable proposal step inside [`MobilePlanChecklistState`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobilePlanStep {
    pub id: String,
    pub op_tag: String,
    pub summary: String,
    pub selected: bool,
}

/// Editable Plan Preview checklist with fail-closed taint and declassification gating.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobilePlanChecklistState {
    pub steps: Vec<MobilePlanStep>,
    pub cursor: usize,
    pub has_tainted_sources: bool,
    pub declassification_confirmed: bool,
}

impl MobilePlanChecklistState {
    /// Projects plan checklist steps onto a [`crate::widgets::MobileKanbanBoardView`].
    #[must_use]
    pub fn kanban_board_widget(
        &self,
        max_cards_per_col: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileKanbanBoardView {
        let mut todo = Vec::new();
        let mut done = Vec::new();
        for (idx, step) in self.steps.iter().enumerate() {
            let card = srx_kit::KanbanCard::new(
                (idx + 1) as u64,
                format!("{} {}", step.op_tag, step.summary),
                if step.selected {
                    srx_kit::KanbanPriority::P2
                } else {
                    srx_kit::KanbanPriority::P1
                },
            );
            if step.selected {
                done.push(card);
            } else {
                todo.push(card);
            }
        }
        let model = srx_kit::KanbanBoardModel::new(
            1,
            "Plan Board",
            vec![
                srx_kit::KanbanColumn::new(1, "TODO", todo),
                srx_kit::KanbanColumn::new(2, "DONE", done),
            ],
        );
        crate::widgets::MobileKanbanBoardView::from_model(
            "plan-kanban-board",
            &model,
            max_cards_per_col,
            form,
        )
    }

    /// Projects plan checklist steps onto a [`crate::widgets::MobileStepperWizardView`].
    #[must_use]
    pub fn stepper_wizard_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileStepperWizardView {
        let steps = self
            .steps
            .iter()
            .enumerate()
            .map(|(idx, step)| {
                let status = if step.selected {
                    srx_kit::WizardStepStatus::Completed
                } else if idx == self.cursor {
                    srx_kit::WizardStepStatus::Active
                } else {
                    srx_kit::WizardStepStatus::Pending
                };
                srx_kit::WizardStep::new((idx + 1) as u64, &step.op_tag, &step.summary)
                    .with_status(status)
            })
            .collect();
        let model = srx_kit::StepperWizardModel::new(1, "Plan Workflow", steps)
            .with_orientation(srx_kit::WizardOrientation::Horizontal)
            .with_active(self.cursor);
        crate::widgets::MobileStepperWizardView::from_model("plan-workflow-stepper", &model, form)
    }

    /// Creates a bounded, sanitized checklist with declassification unconfirmed by default.
    #[must_use]
    pub fn new(steps: Vec<MobilePlanStep>, has_tainted_sources: bool) -> Self {
        let clean_steps: Vec<MobilePlanStep> = steps
            .into_iter()
            .take(MAX_MOBILE_PLAN_STEPS)
            .map(|step| MobilePlanStep {
                id: MobilePostureState::sanitize_lane_b_preview(&step.id),
                op_tag: MobilePostureState::sanitize_lane_b_preview(&step.op_tag),
                summary: MobilePostureState::sanitize_lane_b_preview(&step.summary),
                selected: step.selected,
            })
            .collect();
        Self {
            steps: clean_steps,
            cursor: 0,
            has_tainted_sources,
            declassification_confirmed: false,
        }
    }

    /// Moves the selection cursor with modular wrap-around.
    pub fn move_cursor(&mut self, delta: isize) {
        let len = self.steps.len();
        if len == 0 {
            self.cursor = 0;
            return;
        }
        let len_i = isize::try_from(len).unwrap_or(isize::MAX);
        let cur_i = isize::try_from(self.cursor.min(len - 1)).unwrap_or(0);
        let next = (cur_i.saturating_add(delta % len_i) + len_i) % len_i;
        self.cursor = usize::try_from(next).unwrap_or(0);
    }

    /// Toggles selection for `index` and returns the new selection state.
    pub fn toggle_index(&mut self, index: usize) -> Option<bool> {
        let step = self.steps.get_mut(index)?;
        step.selected = !step.selected;
        Some(step.selected)
    }

    /// Toggles selection for the step under the current cursor.
    pub fn toggle_cursor(&mut self) -> Option<bool> {
        self.toggle_index(self.cursor)
    }

    /// Selects every plan step.
    pub fn select_all(&mut self) {
        for step in &mut self.steps {
            step.selected = true;
        }
    }

    /// Clears selection on every plan step.
    pub fn clear_all(&mut self) {
        for step in &mut self.steps {
            step.selected = false;
        }
    }

    /// Counts currently selected plan steps.
    #[must_use]
    pub fn selected_count(&self) -> usize {
        self.steps.iter().filter(|s| s.selected).count()
    }

    /// Returns total step count in the checklist.
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.steps.len()
    }

    /// Returns IDs of all selected steps in display order.
    #[must_use]
    pub fn selected_ids(&self) -> Vec<String> {
        self.steps
            .iter()
            .filter(|s| s.selected)
            .map(|s| s.id.clone())
            .collect()
    }

    /// Records explicit operator confirmation for tainted external sources.
    pub fn confirm_declassification(&mut self) {
        self.declassification_confirmed = true;
    }

    /// Returns `true` when at least one step is selected and taint gating is satisfied.
    #[must_use]
    pub fn can_apply(&self) -> bool {
        self.selected_count() > 0 && (!self.has_tainted_sources || self.declassification_confirmed)
    }

    /// Projects checklist steps onto a [`crate::widgets::MobileActionListView`].
    #[must_use]
    pub fn action_list_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileActionListView {
        let items: Vec<srx_kit::ActionItemModel> = self
            .steps
            .iter()
            .enumerate()
            .map(|(idx, step)| {
                srx_kit::ActionItemModel::new(
                    idx as u64 + 1,
                    format!("[{}] {}", step.op_tag, step.summary),
                    step.id.clone(),
                )
            })
            .collect();
        let mut model = srx_kit::ActionListModel::new(
            1,
            "Plan Steps",
            items,
            srx_kit::ActionListOrientation::Vertical,
        );
        for (idx, step) in self.steps.iter().enumerate() {
            if step.selected {
                let _ = model.selection_mut().toggle(idx);
            }
        }
        crate::widgets::MobileActionListView::from_model("plan-checklist", &model, form)
    }

    /// Projects plan checklist navigation chords onto a [`crate::widgets::MobileShortcutHelpView`].
    #[must_use]
    pub fn shortcut_help_widget(
        &self,
        safety_sealed: bool,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileShortcutHelpView {
        let model = srx_kit::ShortcutHelpSheetModel::new(
            1,
            "Plan Shortcuts",
            vec![
                srx_kit::ShortcutEntry::new(1, "Nav", "j/k", "Move cursor"),
                srx_kit::ShortcutEntry::new(2, "Select", "Space", "Toggle step"),
                srx_kit::ShortcutEntry::new(3, "Bulk", "a", "Select all"),
                srx_kit::ShortcutEntry::new(4, "Bulk", "c", "Clear all"),
            ],
            !form.is_read_only(),
        );
        crate::widgets::MobileShortcutHelpView::from_model(
            "plan-shortcuts",
            &model,
            safety_sealed,
            8,
            form,
        )
    }

    /// Encodes plan checklist state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self)
            .map_err(|e| MobileError::Codec(format!("encode plan checklist: {e}")))
    }

    /// Decodes plan checklist state from JSON, bounds lengths, scrubs text, and clamps cursor.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let mut decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode plan checklist: {e}")))?;
        decoded.steps.truncate(MAX_MOBILE_PLAN_STEPS);
        for step in &mut decoded.steps {
            step.id = MobilePostureState::sanitize_lane_b_preview(&step.id);
            step.op_tag = MobilePostureState::sanitize_lane_b_preview(&step.op_tag);
            step.summary = MobilePostureState::sanitize_lane_b_preview(&step.summary);
        }
        decoded.cursor = if decoded.steps.is_empty() {
            0
        } else {
            decoded.cursor.min(decoded.steps.len() - 1)
        };
        Ok(decoded)
    }
}

/// All 12 built-in Antigravity workflows available across mobile companion clients.
pub const ANTIGRAVITY_MOBILE_WORKFLOWS: &[&str] = &[
    "/plan",
    "/fast",
    "/btw",
    "/goal",
    "/compact",
    "/schedule",
    "/browser",
    "/grill-me",
    "/teamwork",
    "/learn",
    "/boost",
    "/ask",
];

/// Password-manager vault domains always denied by mobile browser preview controls.
const MOBILE_BLOCKED_VAULT_DOMAINS: &[&str] = &[
    "1password.com",
    "my.1password.com",
    "bitwarden.com",
    "vault.bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    "passwords.google.com",
    "proton.me",
];

/// Fail-closed mobile browser URL validator blocking vault domains and non-HTTP(S) schemes.
#[derive(Clone, Debug, Default)]
pub struct MobileBrowserGuard;

impl MobileBrowserGuard {
    /// Checks whether `url` is safe to request from the isolated daemon browser worker.
    pub fn validate_url(url: &str) -> Result<String, &'static str> {
        let trimmed = url.trim();
        if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
            return Err("invalid browser url");
        }
        let lower = trimmed.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("https://")
            .or_else(|| lower.strip_prefix("http://"))
            .ok_or("only http or https urls allowed")?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority
            .rsplit('@')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.');
        if host.is_empty() {
            return Err("missing browser host");
        }
        for blocked in MOBILE_BLOCKED_VAULT_DOMAINS {
            if host == *blocked || host.ends_with(&format!(".{blocked}")) {
                return Err("password manager vault domain blocked");
            }
        }
        Ok(trimmed.to_owned())
    }

    /// Validates an isolated browser profile name (1..=64 ASCII alphanumeric, `-`, or `_`).
    pub fn validate_profile(profile: &str) -> Result<String, &'static str> {
        let trimmed = profile.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid browser profile name");
        }
        Ok(trimmed.to_owned())
    }

    fn validate_rel_path(rel_path: &str) -> Result<String, &'static str> {
        let trimmed = rel_path.trim();
        if trimmed.is_empty()
            || trimmed.len() > 4096
            || trimmed.starts_with(['/', '\\'])
            || trimmed.contains(':')
            || trimmed.contains('\\')
            || trimmed.chars().any(srx_proto::is_invisible_or_control)
            || trimmed
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err("invalid relative workspace path");
        }
        Ok(trimmed.to_owned())
    }

    /// Builds a validated `BrowserResizeReq`, rejecting TV kiosk mutations and invalid dimensions.
    pub fn build_resize_req(
        profile: &str,
        width: u32,
        height: u32,
        kiosk_tv: bool,
    ) -> Result<srx_proto::BrowserResizeReq, &'static str> {
        if kiosk_tv {
            return Err("tv kiosk mode is read-only");
        }
        let profile = Self::validate_profile(profile)?;
        if !(1..=4096).contains(&width) || !(1..=4096).contains(&height) {
            return Err("viewport dimensions must be in 1..=4096");
        }
        Ok(srx_proto::BrowserResizeReq {
            profile,
            width,
            height,
        })
    }

    /// Builds a validated `BrowserHistoryReq`, rejecting unknown actions and TV kiosk mutations.
    pub fn build_history_req(
        profile: &str,
        action: &str,
        kiosk_tv: bool,
    ) -> Result<srx_proto::BrowserHistoryReq, &'static str> {
        let profile = Self::validate_profile(profile)?;
        let action = action.trim().to_ascii_lowercase();
        if !matches!(action.as_str(), "list" | "back" | "forward" | "reload") {
            return Err("history action must be list, back, forward, or reload");
        }
        if kiosk_tv && action != "list" {
            return Err("tv kiosk mode is read-only");
        }
        Ok(srx_proto::BrowserHistoryReq { profile, action })
    }

    /// Builds a validated `BrowserCloseReq`, rejecting TV kiosk mutations.
    pub fn build_close_req(
        profile: &str,
        kiosk_tv: bool,
    ) -> Result<srx_proto::BrowserCloseReq, &'static str> {
        if kiosk_tv {
            return Err("tv kiosk mode is read-only");
        }
        Ok(srx_proto::BrowserCloseReq {
            profile: Self::validate_profile(profile)?,
        })
    }

    /// Builds a confined `MediaRenderPreviewReq` for mobile image/SVG/PDF preview requests.
    pub fn build_media_preview_req(
        rel_path: &str,
        max_width: u32,
        max_height: u32,
        page_index: usize,
    ) -> Result<srx_proto::MediaRenderPreviewReq, &'static str> {
        let rel_path = Self::validate_rel_path(rel_path)?;
        if !(1..=2048).contains(&max_width) || !(1..=2048).contains(&max_height) {
            return Err("media preview dimensions must be in 1..=2048");
        }
        if page_index > 4096 {
            return Err("media preview page index must be <= 4096");
        }
        Ok(srx_proto::MediaRenderPreviewReq {
            worktree_id: String::new(),
            rel_path,
            max_width,
            max_height,
            page_index,
        })
    }

    /// Builds a validated `BrowserInputReq`, rejecting TV kiosk mutations, unknown kinds, or invalid payloads.
    pub fn build_input_req(
        profile: &str,
        frame_epoch: u64,
        kind: &str,
        payload_json: &str,
        kiosk_tv: bool,
    ) -> Result<srx_proto::BrowserInputReq, &'static str> {
        if kiosk_tv {
            return Err("tv kiosk mode is read-only");
        }
        let profile = Self::validate_profile(profile)?;
        let kind = kind.trim().to_ascii_lowercase();
        if !matches!(kind.as_str(), "click" | "type" | "key" | "scroll" | "pinch") {
            return Err("unsupported browser input kind");
        }
        if payload_json.len() > 4096 || payload_json.chars().any(char::is_control) {
            return Err("invalid browser input payload");
        }
        Ok(srx_proto::BrowserInputReq {
            profile,
            frame_epoch,
            kind,
            payload_json: payload_json.to_owned(),
        })
    }
}

/// Companion Design Mode overlay state (`A`/`G`/`D`) and fail-closed RPC builders.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDesignOverlayState {
    pub alignment: bool,
    pub grid: bool,
    pub dimensions: bool,
    pub grid_columns: u16,
    pub active_shortcuts: Vec<String>,
}

impl Default for MobileDesignOverlayState {
    fn default() -> Self {
        Self {
            alignment: false,
            grid: false,
            dimensions: false,
            grid_columns: 12,
            active_shortcuts: Vec::new(),
        }
    }
}

impl MobileDesignOverlayState {
    /// Projects design overlay state onto a [`crate::widgets::MobileDrawerSheetView`].
    #[must_use]
    pub fn drawer_sheet_widget(
        &self,
        max_rows: usize,
        safety_sealed: bool,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileDrawerSheetView {
        let mut lines = vec![format!(
            "alignment={} grid={} dimensions={} cols={}",
            self.alignment, self.grid, self.dimensions, self.grid_columns
        )];
        lines.extend(self.active_shortcuts.iter().cloned());
        let model = srx_kit::DrawerSheetModel::new(
            1,
            srx_kit::DrawerEdge::Right,
            "Design Overlays",
            lines,
            300,
            !safety_sealed,
        );
        crate::widgets::MobileDrawerSheetView::from_model(
            "design-overlay-drawer",
            &model,
            max_rows,
            safety_sealed,
            form,
        )
    }

    /// Builds mobile overlay state from a daemon `DesignOverlayStateResp`.
    pub fn from_resp(resp: &srx_proto::DesignOverlayStateResp) -> Self {
        Self {
            alignment: resp.alignment,
            grid: resp.grid,
            dimensions: resp.dimensions,
            grid_columns: resp.grid_columns,
            active_shortcuts: resp
                .active_shortcuts
                .iter()
                .take(16)
                .map(|s| sanitize_lane_b_display(s))
                .collect(),
        }
    }

    /// Builds a validated `DesignOverlayToggleReq`, rejecting TV kiosk mutations.
    pub fn build_toggle_req(
        mode_key: &str,
        kiosk_tv: bool,
    ) -> Result<srx_proto::DesignOverlayToggleReq, &'static str> {
        if kiosk_tv {
            return Err("tv kiosk mode is read-only");
        }
        let trimmed = mode_key.trim();
        if trimmed.eq_ignore_ascii_case("reset") {
            return Ok(srx_proto::DesignOverlayToggleReq {
                reset: true,
                ..srx_proto::DesignOverlayToggleReq::default()
            });
        }
        let upper = trimmed.to_ascii_uppercase();
        if !matches!(upper.as_str(), "A" | "G" | "D") {
            return Err("design overlay mode must be A, G, D, or reset");
        }
        Ok(srx_proto::DesignOverlayToggleReq {
            toggle_modes: vec![upper],
            ..srx_proto::DesignOverlayToggleReq::default()
        })
    }

    /// Builds a confined `DesignSourcemapResolveReq`, rejecting TV kiosk mutations and traversal.
    pub fn build_sourcemap_req(
        map_rel_path: &str,
        generated_line: u32,
        generated_column: u32,
        kiosk_tv: bool,
    ) -> Result<srx_proto::DesignSourcemapResolveReq, &'static str> {
        if kiosk_tv {
            return Err("tv kiosk mode is read-only");
        }
        let map_rel_path = MobileBrowserGuard::validate_rel_path(map_rel_path)?;
        Ok(srx_proto::DesignSourcemapResolveReq {
            worktree_id: String::new(),
            map_rel_path,
            generated_line,
            generated_column,
        })
    }

    /// Returns a compact badge summary for mobile and tablet headers.
    pub fn summary_badge(&self) -> String {
        if self.active_shortcuts.is_empty() {
            format!("Design: off ({} col)", self.grid_columns)
        } else {
            format!(
                "Design: {} ({} col)",
                self.active_shortcuts.join("/"),
                self.grid_columns
            )
        }
    }
}

fn default_mobile_work_mode() -> String {
    "software_engineering".to_owned()
}

/// Mobile-side Antigravity ADE settings with fail-closed untrusted tighten-only clamping.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AntigravityMobileSettings {
    pub active_model: String,
    pub thinking_level: String,
    pub preset: String,
    pub sandbox_enabled: bool,
    pub non_workspace_file_access: String,
    pub internet_access: String,
    pub notifications_enabled: bool,
    pub keep_awake: bool,
    pub browser_allowlist: Vec<String>,
    #[serde(default = "default_mobile_work_mode")]
    pub work_mode: String,
    #[serde(default)]
    pub browser_tab_muted: bool,
}

impl Default for AntigravityMobileSettings {
    fn default() -> Self {
        Self {
            active_model: "local-default".to_owned(),
            thinking_level: "high".to_owned(),
            preset: "request_review".to_owned(),
            sandbox_enabled: true,
            non_workspace_file_access: "ask".to_owned(),
            internet_access: "ask".to_owned(),
            notifications_enabled: true,
            keep_awake: false,
            browser_allowlist: Vec::new(),
            work_mode: default_mobile_work_mode(),
            browser_tab_muted: false,
        }
    }
}

impl AntigravityMobileSettings {
    fn preset_rank(p: &str) -> u8 {
        match p {
            "strict" => 3,
            "request_review" => 2,
            "proceed_in_sandbox" => 1,
            _ => 0,
        }
    }

    fn access_rank(a: &str) -> u8 {
        match a {
            "deny" => 2,
            "ask" => 1,
            _ => 0,
        }
    }

    fn normalize_work_mode(mode: &str) -> String {
        if mode.trim() == "knowledge_work" {
            "knowledge_work".to_owned()
        } else {
            "software_engineering".to_owned()
        }
    }

    /// Synchronizes mobile settings from a daemon `AntigravitySettingsDto`.
    pub fn apply_daemon_dto(&mut self, dto: &srx_proto::AntigravitySettingsDto) {
        self.active_model = dto.active_model.clone();
        self.thinking_level = dto.thinking_level.clone();
        self.preset = dto.preset.clone();
        self.sandbox_enabled = dto.sandbox_enabled;
        self.non_workspace_file_access = dto.non_workspace_file_access.clone();
        self.internet_access = dto.internet_access.clone();
        self.notifications_enabled = dto.notifications_enabled;
        self.keep_awake = dto.keep_awake;
        self.browser_allowlist = dto.browser_allowlist.clone();
        self.work_mode = Self::normalize_work_mode(&dto.work_mode);
        self.browser_tab_muted = dto.browser_tab_muted;
    }

    /// Applies an update while refusing to loosen security when `trusted_workspace` is false.
    pub fn apply_clamped(&mut self, incoming: &Self, trusted_workspace: bool) {
        self.active_model = incoming.active_model.clone();
        self.thinking_level = incoming.thinking_level.clone();
        self.notifications_enabled = incoming.notifications_enabled;
        self.keep_awake = incoming.keep_awake;
        self.work_mode = Self::normalize_work_mode(&incoming.work_mode);
        self.browser_tab_muted = incoming.browser_tab_muted;
        if trusted_workspace {
            self.preset = incoming.preset.clone();
            self.sandbox_enabled = incoming.sandbox_enabled;
            self.non_workspace_file_access = incoming.non_workspace_file_access.clone();
            self.internet_access = incoming.internet_access.clone();
            self.browser_allowlist = incoming.browser_allowlist.clone();
        } else {
            if Self::preset_rank(&incoming.preset) >= Self::preset_rank(&self.preset) {
                self.preset = incoming.preset.clone();
            }
            if incoming.sandbox_enabled {
                self.sandbox_enabled = true;
            }
            if Self::access_rank(&incoming.non_workspace_file_access)
                >= Self::access_rank(&self.non_workspace_file_access)
            {
                self.non_workspace_file_access = incoming.non_workspace_file_access.clone();
            }
            if Self::access_rank(&incoming.internet_access)
                >= Self::access_rank(&self.internet_access)
            {
                self.internet_access = incoming.internet_access.clone();
            }
        }
    }
}

/// Mobile representation of a live `srxd` subagent card.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileSubagentCard {
    pub conversation_id: String,
    pub type_name: String,
    pub role: String,
    pub state: String,
}

/// Mobile representation of a scheduled cron or one-shot task.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileScheduleCard {
    pub automation_id: String,
    pub cron_expr: String,
    pub prompt_text: String,
    pub enabled: bool,
}

impl MobileScheduleCard {
    /// Projects this schedule card onto a [`crate::widgets::MobileCalendarGridView`].
    #[must_use]
    pub fn calendar_grid_widget(
        &self,
        initial: srx_kit::CalendarDate,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileCalendarGridView {
        let model = srx_kit::CalendarGridModel::new(1, &self.automation_id, initial)
            .with_disabled(!self.enabled);
        crate::widgets::MobileCalendarGridView::from_model("schedule-calendar-grid", &model, form)
    }

    /// Projects this schedule card time onto a [`crate::widgets::MobileTimeInputView`].
    #[must_use]
    pub fn time_input_widget(
        &self,
        initial: srx_kit::TimeValue,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTimeInputView {
        let model = srx_kit::TimeInputModel::new(1, &self.automation_id, initial)
            .with_disabled(!self.enabled);
        crate::widgets::MobileTimeInputView::from_model("schedule-time-input", &model, form)
    }
}

/// Mobile representation of a discovered `.agents/` customization entry.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileCustomizationCard {
    pub name: String,
    pub kind: String,
    pub scope: String,
    pub trigger: Option<String>,
}

/// Mobile representation of a digest-pinned `/learn` draft awaiting approval.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileLearnDraftCard {
    pub kind: String,
    pub slug: String,
    pub target_rel_path: String,
    pub confirmed_sha256_hex: String,
}

impl MobileLearnDraftCard {
    /// Projects this `/learn` draft summary onto a [`crate::widgets::MobileMarkdownViewerView`].
    #[must_use]
    pub fn markdown_viewer_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileMarkdownViewerView {
        let source = format!(
            "# {}\n- kind: {}\n- path: {}\n- sha256: {}",
            self.slug, self.kind, self.target_rel_path, self.confirmed_sha256_hex
        );
        let model = srx_kit::MarkdownViewerModel::new(1, "Learn Draft", &source);
        crate::widgets::MobileMarkdownViewerView::from_model(
            "learn-draft-markdown",
            &model,
            max_rows,
            form,
        )
    }
}

/// Mobile representation of an interactive single- or multi-select AskQuestion card.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileAskQuestionCard {
    pub question: String,
    pub options: Vec<String>,
    pub multi_select: bool,
}

impl MobileAskQuestionCard {
    /// Projects this prompt onto a [`crate::widgets::MobileDialogSheetView`] snapshot.
    #[must_use]
    pub fn dialog_sheet_widget(
        &self,
        viewport_w: u32,
        safety_sealed: bool,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileDialogSheetView {
        let actions = self
            .options
            .iter()
            .enumerate()
            .map(|(idx, opt)| srx_kit::ActionItemModel::new((idx + 1) as u64, opt.as_str(), ""))
            .collect();
        let model = srx_kit::DialogSheetModel::new(1, "Question", &self.question, actions, true);
        crate::widgets::MobileDialogSheetView::from_model(
            "ask-question",
            &model,
            viewport_w,
            safety_sealed,
            form,
        )
    }
}

/// Pure-Rust adaptive fidelity controller for phone, tablet, and TV companion surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileMorphState {
    pub surface_kind: SurfaceKind,
    pub morph_engine: MorphPolicyEngine,
    pub morph_slider: MorphSliderState,
    pub host_snapshot: HostCapabilitySnapshot,
    last_effect_intent: EffectIntent,
}

impl MobileMorphState {
    /// Creates a new companion morph state bounded for `surface_kind`.
    pub fn new(surface_kind: SurfaceKind) -> Self {
        let is_tv = surface_kind == SurfaceKind::TvKiosk;
        let tier_range = TierRange::new(
            FidelityProfile::Flat,
            if is_tv {
                FidelityProfile::Flat
            } else {
                FidelityProfile::Layered
            },
        );
        let mut morph_engine = MorphPolicyEngine::new(tier_range);
        let host_snapshot = HostCapabilitySnapshot {
            display_refresh_mhz: DEFAULT_REFRESH_MHZ,
            gpu_kind: GpuAdapterKind::Unified,
            supports_verified_backdrop_blur: !is_tv,
            available_ram_bytes: Some(4 * 1024 * 1024 * 1024),
            power_source: if is_tv {
                PowerSource::Ac
            } else {
                PowerSource::Battery
            },
            thermal_state: ThermalLevel::Nominal,
            remote_session: RemoteKind::Local,
            true_black_oled: is_tv,
            health: ProbeHealthMap::all_live(),
            ..HostCapabilitySnapshot::default()
        };
        let mut morph_slider = MorphSliderState::default();
        let last_effect_intent = morph_engine.evaluate(&host_snapshot, &morph_slider, &[], 0);
        morph_slider.active_profile = last_effect_intent.profile;
        Self {
            surface_kind,
            morph_engine,
            morph_slider,
            host_snapshot,
            last_effect_intent,
        }
    }

    /// Returns the most recently evaluated adaptive fidelity [`EffectIntent`].
    pub const fn active_intent(&self) -> EffectIntent {
        self.last_effect_intent
    }

    /// Re-evaluates adaptive fidelity policy with monotonic timestamp `now_ms`.
    pub fn evaluate(&mut self, now_ms: u64) -> EffectIntent {
        let intent =
            self.morph_engine
                .evaluate(&self.host_snapshot, &self.morph_slider, &[], now_ms);
        self.morph_slider.active_profile = intent.profile;
        self.last_effect_intent = intent;
        intent
    }

    /// Updates the Morph Level Slider, rejecting mutations on read-only TV kiosks.
    pub fn set_morph_slider(
        &mut self,
        auto: bool,
        level_pct: u8,
        preferred_profile: Option<FidelityProfile>,
        now_ms: u64,
    ) -> Result<EffectIntent, MobileError> {
        if self.surface_kind == SurfaceKind::TvKiosk {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        self.morph_slider.auto = auto;
        self.morph_slider.level_pct = level_pct.min(100);
        self.morph_slider.preferred_profile = if auto { None } else { preferred_profile };
        self.morph_engine.reset_backoff();
        Ok(self.evaluate(now_ms))
    }

    /// Updates reported refresh rate, power, thermal, and RAM telemetry and re-evaluates policy.
    pub fn update_device_telemetry(
        &mut self,
        refresh_mhz: u32,
        power: PowerSource,
        thermal: ThermalLevel,
        available_ram_bytes: Option<u64>,
        now_ms: u64,
    ) -> EffectIntent {
        self.host_snapshot.display_refresh_mhz = if refresh_mhz == 0 {
            DEFAULT_REFRESH_MHZ
        } else {
            refresh_mhz
        };
        self.host_snapshot.power_source = power;
        self.host_snapshot.thermal_state = thermal;
        self.host_snapshot.available_ram_bytes = available_ram_bytes;
        self.host_snapshot.health.display = ProbeHealth::Live;
        self.host_snapshot.health.power = ProbeHealth::Live;
        self.host_snapshot.health.thermal = ProbeHealth::Live;
        self.host_snapshot.health.memory = ProbeHealth::Live;
        self.evaluate(now_ms)
    }

    /// Records one active rendered frame duration in microseconds and re-evaluates policy.
    pub fn record_frame_time_us(&mut self, frame_us: u64, now_ms: u64) -> EffectIntent {
        self.morph_engine.record_frame_time_us(frame_us, now_ms);
        self.evaluate(now_ms)
    }
}

/// Packs an `srx_icons::theme::Rgba8` color into `0xRRGGBBAA` order.
const fn pack_rgba8(c: srx_icons::theme::Rgba8) -> u32 {
    ((c.r as u32) << 24) | ((c.g as u32) << 16) | ((c.b as u32) << 8) | (c.a as u32)
}

/// Converts a `FidelityProfile` byte (`0..=5`) into the typed enum.
const fn fidelity_from_u8(raw: u8) -> Option<FidelityProfile> {
    FidelityProfile::from_u8(raw)
}

/// Returns the human-readable display name for one built-in `ThemeId`.
const fn theme_display_name(id: srx_icons::theme::ThemeId) -> &'static str {
    use srx_icons::theme::ThemeId;
    match id {
        ThemeId::SharbhDark => "Sharbh Dark",
        ThemeId::SharbhLight => "Sharbh Light",
        ThemeId::PatraDark => "Patra Dark",
        ThemeId::PatraLight => "Patra Light",
        ThemeId::SandhyaDark => "Sandhya Dark",
        ThemeId::SandhyaLight => "Sandhya Light",
        ThemeId::ShunyaDark => "Shunya Dark",
        ThemeId::ShunyaLight => "Shunya Light",
        ThemeId::SutraDark => "Sutra Dark",
        ThemeId::SutraLight => "Sutra Light",
        ThemeId::AranyaDark => "Aranya Dark",
        ThemeId::AranyaLight => "Aranya Light",
        ThemeId::LohaDark => "Loha Dark",
        ThemeId::LohaLight => "Loha Light",
        ThemeId::YantraDark => "Yantra Dark",
        ThemeId::YantraLight => "Yantra Light",
        ThemeId::ShulniDark => "Shulni Dark",
        ThemeId::ShulniLight => "Shulni Light",
        ThemeId::PrangriDark => "Prangri Dark",
        ThemeId::PrangriLight => "Prangri Light",
        ThemeId::MandrhDark => "Mandrh Dark",
        ThemeId::MandrhLight => "Mandrh Light",
        ThemeId::HcDark => "High Contrast Dark",
        ThemeId::HcLight => "High Contrast Light",
    }
}

/// Minimum left-edge OS back-gesture exclusion width on mobile (`design/minimal.md`).
pub const MOBILE_LEFT_EDGE_OS_EXCLUSION_PT: u16 = 24;

/// Minimum interactive touch target on iOS (`pt`, `density.rs` `touch_floors`).
pub const MOBILE_IOS_MIN_TOUCH_TARGET_PT: u16 = 44;

/// Minimum interactive touch target on Android (`dp`, `density.rs` `touch_floors`).
pub const MOBILE_ANDROID_MIN_TOUCH_TARGET_DP: u16 = 48;

/// Pure-data mobile scroll-collapse chrome state preserving frozen `srx_mobile.h` C-ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MobileChromeScrollState {
    pub posture: srx_kit::ChromePosture,
    pub bars_collapsed: bool,
    pub pin_reasons: u8,
}

impl Default for MobileChromeScrollState {
    fn default() -> Self {
        Self::new()
    }
}

impl MobileChromeScrollState {
    /// Creates the default pure-canvas mobile state with collapsed bars.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            posture: srx_kit::CANONICAL_SURFACE_DEFAULTS.chrome_posture,
            bars_collapsed: true,
            pin_reasons: 0,
        }
    }

    /// Updates resting chrome posture and expands bars when leaving `Canvas` or pinned.
    pub fn set_posture(&mut self, posture: srx_kit::ChromePosture) {
        self.posture = posture;
        self.bars_collapsed =
            matches!(posture, srx_kit::ChromePosture::Canvas) && self.pin_reasons == 0;
    }

    /// Updates active `Zone-0` pin reason flags; pinned state always expands bars.
    pub fn set_pin_reasons(&mut self, pin_reasons: u8) {
        self.pin_reasons = pin_reasons;
        if pin_reasons != 0 {
            self.bars_collapsed = false;
        }
    }

    /// Applies a vertical scroll delta (`> 0` collapses on downward scroll, `< 0` reveals).
    ///
    /// Active `Zone-0` pin reasons prevent collapse unconditionally.
    pub fn on_scroll_delta(&mut self, delta_y_pt: i32) -> bool {
        if self.pin_reasons != 0 {
            self.bars_collapsed = false;
        } else if matches!(self.posture, srx_kit::ChromePosture::Canvas) {
            if delta_y_pt > 0 {
                self.bars_collapsed = true;
            } else if delta_y_pt < 0 {
                self.bars_collapsed = false;
            }
        } else {
            self.bars_collapsed = false;
        }
        self.bars_collapsed
    }

    /// Rejects reveal drags starting inside the `24 pt` left-edge OS back-swipe exclusion band.
    #[must_use]
    pub const fn accepts_reveal_drag_at_x_pt(x_pt: u16) -> bool {
        x_pt >= MOBILE_LEFT_EDGE_OS_EXCLUSION_PT
    }

    /// Resolves the effective pure-canvas chrome policy for this mobile or TV surface.
    #[must_use]
    pub const fn resolved_policy(
        &self,
        is_tv: bool,
        auto_hc: bool,
        reduced_motion: bool,
    ) -> srx_kit::ResolvedChromePolicy {
        let surface = if is_tv {
            srx_kit::ChromePolicySurface::TvKiosk
        } else {
            srx_kit::ChromePolicySurface::Mobile
        };
        srx_kit::resolve_chrome_policy(srx_kit::ChromePolicyInput {
            surface,
            requested_posture: Some(self.posture),
            from_repo_config: false,
            pin_reasons: self.pin_reasons,
            auto_hc,
            reduced_motion,
            accesskit_active: false,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        })
    }
}

/// Single-source appearance state backing the frozen ABI-v1 appearance bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileAppearanceState {
    surface_kind: SurfaceKind,
    theme_ref: srx_icons::community::ThemeRef,
    theme_polarity: srx_kit::ThemePolarityMode,
    cvd_safe: bool,
    density: srx_kit::density::UiDensity,
    fidelity: FidelityProfile,
    fallback_clamp_reason: Option<String>,
}

impl Default for MobileAppearanceState {
    fn default() -> Self {
        Self::new(SurfaceKind::Mobile)
    }
}

impl MobileAppearanceState {
    /// Resolves the pure-canvas chrome policy for this mobile or TV surface.
    #[must_use]
    pub const fn chrome_policy(
        &self,
        pin_reasons: u8,
        auto_hc: bool,
        reduced_motion: bool,
    ) -> srx_kit::ResolvedChromePolicy {
        let surface = if matches!(self.surface_kind, SurfaceKind::TvKiosk) {
            srx_kit::ChromePolicySurface::TvKiosk
        } else {
            srx_kit::ChromePolicySurface::Mobile
        };
        srx_kit::resolve_chrome_policy(srx_kit::ChromePolicyInput {
            surface,
            requested_posture: Some(srx_kit::CANONICAL_SURFACE_DEFAULTS.chrome_posture),
            from_repo_config: false,
            pin_reasons,
            auto_hc,
            reduced_motion,
            accesskit_active: false,
            tabs_auto_hide: None,
            status_bar_auto_hide: None,
        })
    }

    /// Projects appearance palette swatches onto a [`crate::widgets::MobileColorSwatchPickerView`].
    #[must_use]
    pub fn color_swatch_picker_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileColorSwatchPickerView {
        let model = srx_kit::ColorSwatchPickerModel::new(
            1,
            "Palette Swatches",
            vec![
                srx_kit::ColorSwatch::new(1, "Rust", 0xFFD9_532F),
                srx_kit::ColorSwatch::new(2, "Gold", 0xFFF2_B705),
                srx_kit::ColorSwatch::new(3, "Cobalt", 0xFF2D_6CDF),
                srx_kit::ColorSwatch::new(4, "Emerald", 0xFF21_9653),
            ],
            4,
        )
        .with_selected(usize::from(self.cvd_safe));
        crate::widgets::MobileColorSwatchPickerView::from_model(
            "appearance-color-swatches",
            &model,
            form,
        )
    }

    /// Creates appearance state initialized from `srx_kit::CANONICAL_SURFACE_DEFAULTS`
    /// (`TvKiosk` clamped to `Comfortable` + `F2 Flat`).
    pub fn new(surface_kind: SurfaceKind) -> Self {
        let is_tv = surface_kind == SurfaceKind::TvKiosk;
        Self {
            surface_kind,
            theme_ref: srx_icons::community::ThemeRef::Builtin(
                srx_icons::theme::ThemeId::SharbhDark,
            ),
            theme_polarity: srx_kit::CANONICAL_SURFACE_DEFAULTS.theme_mode,
            cvd_safe: false,
            density: if is_tv {
                srx_kit::density::UiDensity::Comfortable
            } else {
                srx_kit::CANONICAL_SURFACE_DEFAULTS.density
            },
            fidelity: if is_tv {
                FidelityProfile::Flat
            } else {
                srx_kit::CANONICAL_SURFACE_DEFAULTS.fidelity
            },
            fallback_clamp_reason: None,
        }
    }

    /// Returns the active [`srx_kit::ThemePolarityMode`] (`System` by default).
    #[must_use]
    pub const fn theme_polarity(&self) -> srx_kit::ThemePolarityMode {
        self.theme_polarity
    }

    /// Updates [`srx_kit::ThemePolarityMode`] and resolves matching polarity while preserving any active community or built-in family.
    pub fn set_theme_polarity(&mut self, mode: srx_kit::ThemePolarityMode, os_prefers_light: bool) {
        self.theme_polarity = mode;
        let want_dark = !mode.resolve_prefers_light(os_prefers_light);
        if self.theme_ref.is_dark() != want_dark {
            self.theme_ref = self.theme_ref.counterpart();
        }
    }

    /// Returns the full-pill radius for the active effective fidelity tier.
    #[must_use]
    pub const fn pill_radius_px(&self) -> u16 {
        let effective_fidelity = if matches!(self.surface_kind, SurfaceKind::TvKiosk) {
            FidelityProfile::Flat
        } else {
            self.fidelity
        };
        srx_kit::morph_pill_radius_px(effective_fidelity)
    }

    /// Returns the Antigravity pill/chip/button padding metrics for the effective density.
    #[must_use]
    pub const fn pill_padding_metrics(&self) -> srx_kit::PillPaddingMetrics {
        let is_tv = matches!(self.surface_kind, SurfaceKind::TvKiosk);
        let density_res = srx_kit::density::resolve_effective_density(
            self.density,
            srx_kit::density::DensitySource::Interactive,
            is_tv,
            None,
        );
        srx_kit::pill_padding_metrics(density_res.effective)
    }

    /// Updates the host surface kind, applying the read-only `Comfortable` + `F2 Flat` lock on TV kiosks.
    pub fn set_surface(&mut self, surface_kind: SurfaceKind) {
        self.surface_kind = surface_kind;
        if surface_kind == SurfaceKind::TvKiosk {
            if self.density != srx_kit::density::UiDensity::Comfortable {
                self.fallback_clamp_reason = Some("tv_kiosk_locked".to_owned());
            }
            self.density = srx_kit::density::UiDensity::Comfortable;
            self.fidelity = FidelityProfile::Flat;
        }
    }

    /// Returns the resolved appearance snapshot with packed `0xRRGGBBAA` tokens from `srx-icons`.
    pub fn snapshot(&self) -> crate::MobileAppearanceDto {
        let is_tv = self.surface_kind == SurfaceKind::TvKiosk;
        let density_res = srx_kit::density::resolve_effective_density(
            self.density,
            srx_kit::density::DensitySource::Interactive,
            is_tv,
            None,
        );
        let touch_target_ios_pt = srx_kit::density::effective_touch_target_pt(
            density_res.effective,
            srx_kit::BreakpointClass::Compact,
        );
        let touch_target_android_dp = srx_kit::density::effective_touch_target_android_dp(
            density_res.effective,
            srx_kit::BreakpointClass::Compact,
        );
        let tv_touch_target_pt = srx_kit::density::effective_touch_target_pt(
            srx_kit::density::UiDensity::Comfortable,
            srx_kit::BreakpointClass::TenFoot,
        );
        let palette = srx_icons::community::palette_for(self.theme_ref, self.cvd_safe);
        let chrome = palette.chrome();
        let safety = palette.safety();
        let effective_fidelity = if is_tv {
            FidelityProfile::Flat
        } else {
            self.fidelity
        };
        let clamp_reason = density_res
            .clamp_reason
            .map(|r| r.as_str().to_owned())
            .or_else(|| self.fallback_clamp_reason.clone());

        crate::MobileAppearanceDto {
            theme_slug: self.theme_ref.slug().to_owned(),
            is_dark: palette.is_dark(),
            cvd_safe: self.cvd_safe,
            density_u8: density_res.effective.to_u8(),
            density_card_pad_px: density_res.metrics.card_pad_px,
            density_section_gap_px: density_res.metrics.section_gap_px,
            density_item_gap_px: density_res.metrics.item_gap_px,
            density_row_h_px: density_res.metrics.row_h_px,
            touch_target_ios_pt,
            touch_target_android_dp,
            tv_touch_target_pt,
            fidelity_u8: effective_fidelity as u8,
            card_radius_px: srx_kit::morph_card_radius_px(effective_fidelity),
            control_radius_px: srx_kit::morph_control_radius_px(effective_fidelity),
            inner_radius_px: srx_kit::morph_inner_radius_px(effective_fidelity),
            badge_radius_px: srx_kit::morph_badge_radius_px(effective_fidelity),
            clamp_reason,
            bg_canvas_rgba: pack_rgba8(chrome.bg_canvas),
            bg_elevated_rgba: pack_rgba8(chrome.bg_elevated),
            bg_recessed_rgba: pack_rgba8(chrome.bg_recessed),
            fg_primary_rgba: pack_rgba8(chrome.fg_primary),
            fg_muted_rgba: pack_rgba8(chrome.fg_muted),
            border_default_rgba: pack_rgba8(chrome.border_default),
            accent_primary_rgba: pack_rgba8(chrome.accent_primary),
            status_pass_rgba: pack_rgba8(chrome.status_pass),
            status_warn_rgba: pack_rgba8(chrome.status_warn),
            status_fail_rgba: pack_rgba8(chrome.status_fail),
            status_info_rgba: pack_rgba8(chrome.status_info),
            capsule_cedar_bg_rgba: pack_rgba8(safety.cedar.bg()),
            capsule_cedar_fg_rgba: pack_rgba8(safety.cedar.fg()),
            capsule_cedar_border_rgba: pack_rgba8(safety.cedar.border()),
            capsule_tainted_bg_rgba: pack_rgba8(safety.tainted.bg()),
            capsule_tainted_fg_rgba: pack_rgba8(safety.tainted.fg()),
            capsule_tainted_border_rgba: pack_rgba8(safety.tainted.border()),
            capsule_tv_bg_rgba: pack_rgba8(safety.tv_readonly.bg()),
            capsule_tv_fg_rgba: pack_rgba8(safety.tv_readonly.fg()),
            capsule_tv_border_rgba: pack_rgba8(safety.tv_readonly.border()),
        }
    }

    /// Applies an appearance mutation, rejecting TV kiosk mutations (`INV-SURF-10`).
    pub fn apply(
        &mut self,
        theme_slug: &str,
        cvd_safe: bool,
        density_u8: u8,
        fidelity_u8: Option<u8>,
    ) -> Result<crate::MobileAppearanceDto, MobileError> {
        if self.surface_kind == SurfaceKind::TvKiosk {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        let trimmed = theme_slug.trim();
        if trimmed.len() > 128
            || trimmed
                .chars()
                .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec("invalid theme slug".to_owned()));
        }
        let density = srx_kit::density::UiDensity::from_u8(density_u8)
            .ok_or_else(|| MobileError::Codec(format!("invalid density code: {density_u8}")))?;
        let fidelity = match fidelity_u8 {
            Some(raw) => fidelity_from_u8(raw)
                .ok_or_else(|| MobileError::Codec(format!("invalid fidelity code: {raw}")))?,
            None => self.fidelity,
        };
        let normalized = trimmed.to_ascii_lowercase();
        let resolved = srx_icons::community::resolve_ref(srx_icons::theme::ResolveInput {
            cli_theme: Some(&normalized),
            os_prefers_dark: Some(true),
            explicit_cvd_safe: Some(cvd_safe),
            ..srx_icons::theme::ResolveInput::default()
        });
        let clamp_reason = resolved.fallback_reason.map(str::to_owned);
        self.theme_ref = resolved.theme_ref;
        self.cvd_safe = resolved.cvd_safe;
        self.density = density;
        self.fidelity = fidelity;
        self.fallback_clamp_reason = clamp_reason;
        Ok(self.snapshot())
    }

    /// Returns the static catalog of all 64 compiled themes (24 Vyuha + 40 MIT Community).
    pub fn theme_catalog() -> Vec<crate::MobileThemeEntry> {
        srx_icons::community::ThemeRef::all_catalog()
            .iter()
            .copied()
            .map(|theme_ref| {
                let palette = srx_icons::community::palette_for(theme_ref, false);
                let chrome = palette.chrome();
                let (display_name, family, group) = match theme_ref {
                    srx_icons::community::ThemeRef::Builtin(id) => (
                        theme_display_name(id).to_owned(),
                        id.family().map(|f| f.slug()).unwrap_or("accessibility"),
                        "trinity",
                    ),
                    srx_icons::community::ThemeRef::Community(id) => {
                        (id.display_name().to_owned(), id.family(), "community")
                    }
                };
                crate::MobileThemeEntry {
                    slug: theme_ref.slug().to_owned(),
                    display_name,
                    family: family.to_owned(),
                    group: group.to_owned(),
                    is_dark: palette.is_dark(),
                    is_high_contrast: theme_ref.is_high_contrast(),
                    swatch_bg_rgba: pack_rgba8(chrome.bg_canvas),
                    swatch_accent_rgba: pack_rgba8(chrome.accent_primary),
                    swatch_fg_rgba: pack_rgba8(chrome.fg_primary),
                }
            })
            .collect()
    }

    /// Projects the active theme and CVD toggle onto a [`crate::widgets::MobileThemePickerView`].
    #[must_use]
    pub fn theme_picker_widget(
        &self,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileThemePickerView {
        let base_theme = match self.theme_ref {
            srx_icons::community::ThemeRef::Builtin(id) => id,
            srx_icons::community::ThemeRef::Community(_) => srx_icons::theme::ThemeId::SharbhDark,
        };
        let model = srx_kit::ThemePickerModel::new(1, "Theme", base_theme, self.cvd_safe);
        let mut view =
            crate::widgets::MobileThemePickerView::from_model("appearance-theme", &model, form);
        view.selected_slug = self.theme_ref.slug().to_owned();
        view
    }
}

/// Maximum daemon-projected terminal rows retained per mobile patch.
pub const MAX_TERMINAL_GRID_ROWS: usize = 200;
/// Maximum UTF-8 bytes retained per terminal grid row.
pub const MAX_TERMINAL_GRID_ROW_BYTES: usize = 1_024;
/// Maximum byte length of a single SSE v2 line before dropping overflow.
pub const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
/// Maximum byte length of a single SSE v2 `event:` topic name.
pub const MAX_SSE_EVENT_BYTES: usize = 64;
/// Maximum buffered incomplete SSE bytes retained between chunks.
pub const MAX_SSE_BUFFER_BYTES: usize = 256 * 1024;

fn skip_control_string(bytes: &[u8], mut i: usize, allow_bel: bool) -> usize {
    while i < bytes.len() {
        if allow_bel && bytes[i] == 0x07 {
            return i + 1;
        }
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
            return i + 2;
        }
        // 8-bit C1 ST (`U+009C`, UTF-8 `[0xC2, 0x9C]`).
        if bytes[i] == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9C {
            return i + 2;
        }
        i += 1;
    }
    i
}

fn skip_csi_sequence(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if (0x40..=0x7E).contains(&b) {
            break;
        }
        if !(0x20..=0x3F).contains(&b) {
            // Unexpected byte outside CSI parameter/intermediate range; rewind one if non-control.
            if !b.is_ascii_control() {
                return i - 1;
            }
            break;
        }
    }
    i
}

/// Strips terminal escape sequences (`OSC`, `DCS`/`SOS`/`PM`/`APC`, `CSI`, 2-byte `ESC`), removes
/// control/BiDi chars, and redacts secrets.
pub fn strip_osc52_and_sanitize(
    raw: &str,
    matcher: &LinearSecretMatcher,
    max_bytes: usize,
) -> String {
    let bytes = raw.as_bytes();
    let cleaned_cap = max_bytes.saturating_mul(4).max(4_096);
    let mut cleaned = String::with_capacity(raw.len().min(cleaned_cap));
    let mut i = 0usize;
    while i < bytes.len() && cleaned.len() < cleaned_cap {
        if bytes[i] == 0x1B {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                // 7-bit OSC (`ESC ] ... BEL|ST`).
                b']' => {
                    i = skip_control_string(bytes, i + 2, true);
                    continue;
                }
                // 7-bit DCS / SOS / PM / APC (`ESC P|X|^|_ ... ST`).
                b'P' | b'X' | b'^' | b'_' => {
                    i = skip_control_string(bytes, i + 2, false);
                    continue;
                }
                // 7-bit CSI (`ESC [ params final`).
                b'[' => {
                    i = skip_csi_sequence(bytes, i + 2);
                    continue;
                }
                // Single-char 2-byte escape sequence (e.g., `ESC c` RIS).
                next => {
                    i += 2;
                    if !next.is_ascii_control() {
                        continue;
                    }
                    continue;
                }
            }
        }
        let Some(ch) = raw[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
        match ch {
            // 8-bit C1 OSC (`U+009D`).
            '\u{009D}' => {
                i = skip_control_string(bytes, i, true);
                continue;
            }
            // 8-bit C1 DCS / SOS / PM / APC.
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                i = skip_control_string(bytes, i, false);
                continue;
            }
            // 8-bit C1 CSI (`U+009B`).
            '\u{009B}' => {
                i = skip_csi_sequence(bytes, i);
                continue;
            }
            _ => {}
        }
        if ch.is_control() || crate::security::is_bidi_or_invisible_control(ch) {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > cleaned_cap {
            break;
        }
        cleaned.push(ch);
    }
    let (redacted, _) = matcher.redact(&cleaned);
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let mut end = max_bytes;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

/// Sanitizes daemon-projected terminal grid rows for safe mobile rendering.
pub fn sanitize_terminal_grid_rows(
    mut rows: Vec<crate::TerminalGridRow>,
    matcher: &LinearSecretMatcher,
) -> Vec<crate::TerminalGridRow> {
    rows.truncate(MAX_TERMINAL_GRID_ROWS);
    for r in &mut rows {
        r.text = strip_osc52_and_sanitize(&r.text, matcher, MAX_TERMINAL_GRID_ROW_BYTES);
    }
    rows
}

/// One parsed SSE v2 event frame emitted by [`SseV2ChunkParser`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSseFrame {
    pub id: Option<u64>,
    pub event: String,
    pub data: String,
}

/// Bounded incremental SSE v2 chunk parser tracking monotonic `last_seq`.
#[derive(Clone, Debug, Default)]
pub struct SseV2ChunkParser {
    buf: Vec<u8>,
    cur_id: Option<u64>,
    cur_event: Option<String>,
    cur_data: String,
    last_seq: u64,
}

impl SseV2ChunkParser {
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    fn reset_in_progress(&mut self) {
        self.buf.clear();
        self.cur_id = None;
        self.cur_event = None;
        self.cur_data.clear();
    }

    pub fn ingest(&mut self, chunk: &[u8]) -> Result<Vec<ParsedSseFrame>, MobileError> {
        if self.buf.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            self.reset_in_progress();
            return Err(MobileError::Codec(
                "SSE chunk buffer cap exceeded".to_owned(),
            ));
        }
        self.buf.extend_from_slice(chunk);

        let mut out = Vec::new();
        while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
            let mut raw_line: Vec<u8> = self.buf.drain(..=nl).collect();
            raw_line.pop(); // remove trailing `\n`
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            if raw_line.len() > MAX_SSE_LINE_BYTES {
                self.reset_in_progress();
                return Err(MobileError::Codec("SSE line cap exceeded".to_owned()));
            }
            let line = match std::str::from_utf8(&raw_line) {
                Ok(s) => s,
                Err(_) => {
                    self.reset_in_progress();
                    return Err(MobileError::Codec("SSE line is not valid UTF-8".to_owned()));
                }
            };
            if line.is_empty() {
                let id = self.cur_id.take();
                let event = self.cur_event.take();
                let data = std::mem::take(&mut self.cur_data);
                if event.is_some() || !data.is_empty() {
                    if let Some(seq) = id
                        && seq > self.last_seq
                    {
                        self.last_seq = seq;
                    }
                    out.push(ParsedSseFrame {
                        id,
                        event: event.unwrap_or_else(|| "message".to_owned()),
                        data,
                    });
                }
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            if let Some(val) = line.strip_prefix("id:") {
                self.cur_id = val.trim().parse::<u64>().ok();
            } else if let Some(val) = line.strip_prefix("event:") {
                let trimmed = val.trim();
                if trimmed.len() > MAX_SSE_EVENT_BYTES
                    || trimmed
                        .chars()
                        .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
                {
                    self.reset_in_progress();
                    return Err(MobileError::Codec("SSE event name invalid".to_owned()));
                }
                self.cur_event = Some(trimmed.to_owned());
            } else if let Some(val) = line.strip_prefix("data:") {
                let trimmed = val.strip_prefix(' ').unwrap_or(val);
                let extra = usize::from(!self.cur_data.is_empty()).saturating_add(trimmed.len());
                if self.cur_data.len().saturating_add(extra) > MAX_SSE_LINE_BYTES {
                    self.reset_in_progress();
                    return Err(MobileError::Codec("SSE data cap exceeded".to_owned()));
                }
                if !self.cur_data.is_empty() {
                    self.cur_data.push('\n');
                }
                self.cur_data.push_str(trimmed);
            }
        }
        Ok(out)
    }
}

/// Maximum byte cap for a serialized mobile protocol surface snapshot (`256 KiB`).
pub const MAX_MOBILE_PROTOCOL_SURFACE_BYTES: usize = 256 * 1024;

/// Sanitized mobile/tablet projection of [`srx_proto::ProtocolSurfaceState`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobileProtocolSurfaceState {
    pub state: srx_proto::ProtocolSurfaceState,
}

impl MobileProtocolSurfaceState {
    /// Creates an empty mobile protocol surface projection.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes a bounded `ProtocolSurfaceSnapshotResp` JSON payload and enforces sanitization.
    pub fn from_snapshot_json(raw: &[u8]) -> Result<Self, MobileError> {
        if raw.len() > MAX_MOBILE_PROTOCOL_SURFACE_BYTES {
            return Err(MobileError::DraftTooLarge {
                bytes: raw.len(),
                max_bytes: MAX_MOBILE_PROTOCOL_SURFACE_BYTES,
            });
        }
        let resp: srx_proto::ProtocolSurfaceSnapshotResp =
            serde_json::from_slice(raw).map_err(|e| MobileError::Codec(e.to_string()))?;
        Ok(Self {
            state: srx_proto::ProtocolSurfaceState::sanitized_from(resp.state),
        })
    }

    /// Returns `true` when at least one A2A task, AG-UI event, or LSP diagnostic is present.
    #[must_use]
    pub fn has_entries(&self) -> bool {
        !self.state.a2a_tasks.is_empty()
            || !self.state.ag_ui_events.is_empty()
            || !self.state.lsp_diags.is_empty()
    }

    /// Formats a compact status line suitable for phone and tablet cards.
    #[must_use]
    pub fn summary_line(&self) -> String {
        format!(
            "Protocols: a2a={} ag_ui={} lsp={}",
            self.state.a2a_tasks.len(),
            self.state.ag_ui_events.len(),
            self.state.lsp_diags.len()
        )
    }

    /// Projects protocol entries onto a [`crate::widgets::MobileTimelineFeedView`].
    #[must_use]
    pub fn timeline_feed_widget(
        &self,
        max_rows: usize,
        form: crate::widgets::MobileSurfaceForm,
    ) -> crate::widgets::MobileTimelineFeedView {
        let mut events = Vec::new();
        let mut next_id = 1u64;
        for task in &self.state.a2a_tasks {
            events.push(srx_kit::TimelineEvent::new(
                next_id,
                srx_kit::ToastSeverity::Info,
                task.status.as_label(),
                "a2a",
                &task.summary,
            ));
            next_id += 1;
        }
        for diag in &self.state.lsp_diags {
            events.push(srx_kit::TimelineEvent::new(
                next_id,
                srx_kit::ToastSeverity::Warn,
                format!("{}:{}", diag.line, diag.character),
                "lsp",
                &diag.message,
            ));
            next_id += 1;
        }
        let model = srx_kit::TimelineFeedModel::new(1, "Protocol Timeline", events);
        crate::widgets::MobileTimelineFeedView::from_model(
            "protocol-timeline-feed",
            &model,
            max_rows,
            form,
        )
    }
}

#[cfg(test)]
mod ide_summary_tests {
    use super::*;

    #[test]
    fn mobile_ide_summary_enforces_fail_closed_defaults_sanitization_and_bounds() {
        let def = MobileIdeSummary::default();
        assert!(!def.workspace_trusted);
        assert!(def.tasks_auto_run_denied);
        assert_eq!(def.active_profile, "Default");
        assert_eq!(def.active_locale, "en");
        assert_eq!(def.problem_errors, 0);
        assert_eq!(def.problem_warnings, 0);
        assert_eq!(def.active_breakpoints, 0);
        assert_eq!(def.tests_passed, 0);
        assert_eq!(def.tests_failed, 0);
        assert!(!def.zen_mode);

        let dirty = MobileIdeSummary {
            workspace_trusted: false,
            tasks_auto_run_denied: false,
            active_profile: format!("\x1b[31mDev\u{202E}Role{}", "X".repeat(120)),
            active_locale: "\u{200B}\x07".to_owned(),
            problem_errors: 2,
            problem_warnings: 5,
            active_breakpoints: 3,
            tests_passed: 40,
            tests_failed: 1,
            zen_mode: true,
        };
        let clean = dirty.sanitized();
        assert!(!clean.workspace_trusted);
        assert!(clean.tasks_auto_run_denied);
        assert!(!clean.active_profile.contains('\x1b'));
        assert!(!clean.active_profile.contains('\u{202E}'));
        assert!(clean.active_profile.starts_with("DevRole"));
        assert!(clean.active_profile.len() <= MAX_MOBILE_IDE_LABEL_BYTES);
        assert_eq!(clean.active_locale, "en");

        let bytes = match dirty.to_json_bytes() {
            Ok(b) => b,
            Err(e) => panic!("serialize summary failed: {e}"),
        };
        let roundtrip = match MobileIdeSummary::from_json_bytes(&bytes) {
            Ok(s) => s,
            Err(e) => panic!("deserialize summary failed: {e}"),
        };
        assert_eq!(roundtrip, clean);

        let trusted = MobileIdeSummary {
            workspace_trusted: true,
            tasks_auto_run_denied: false,
            ..MobileIdeSummary::default()
        };
        assert!(!trusted.sanitized().tasks_auto_run_denied);

        let oversized = vec![b' '; MAX_MOBILE_IDE_SUMMARY_BYTES + 1];
        assert!(MobileIdeSummary::from_json_bytes(&oversized).is_err());

        let unknown = br#"{"workspace_trusted":false,"extra":1}"#;
        assert!(MobileIdeSummary::from_json_bytes(unknown).is_err());
    }
}

#[cfg(test)]
mod opencode_companion_tests {
    use super::*;

    #[test]
    fn pin_order_dedup_toggle_and_reorder() {
        let mut pins = PinOrderState::default();
        assert_eq!(
            pins.replace_dedup(vec![
                "s1".to_owned(),
                "s2".to_owned(),
                "s1".to_owned(),
                "  ".to_owned(),
            ]),
            vec!["s1", "s2"]
        );
        assert_eq!(pins.toggle("s3"), vec!["s1", "s2", "s3"]);
        assert_eq!(pins.move_up("s3"), vec!["s1", "s3", "s2"]);
        assert_eq!(pins.move_down("s1"), vec!["s3", "s1", "s2"]);
        assert_eq!(pins.reorder(2, 0), vec!["s2", "s3", "s1"]);
        assert_eq!(pins.toggle("s3"), vec!["s2", "s1"]);
    }

    #[test]
    fn mobile_settings_profile_defaults_and_clamps() {
        let mut profile = MobileSettingsProfile::default();
        assert!(profile.require_biometric_tier3);
        assert!(profile.voice_safety_gate);
        assert_eq!(profile.compaction_buffer_pct, 20);
        profile.set_compaction_buffer_pct(0);
        assert_eq!(profile.compaction_buffer_pct, 5);
        profile.set_compaction_buffer_pct(90);
        assert_eq!(profile.compaction_buffer_pct, 50);
    }

    #[test]
    fn wave30_mobile_pin_order_and_settings_profile_hardening() {
        let mut pins = PinOrderState::default();
        let long_id = "s".repeat(129);
        assert_eq!(
            pins.replace_dedup(vec![
                "s1".to_owned(),
                "bad id".to_owned(),
                "bidi\u{202E}id".to_owned(),
                "ctrl\nid".to_owned(),
                long_id,
                " s2 ".to_owned(),
            ]),
            vec!["s1", "s2"]
        );
        assert_eq!(pins.toggle("bad\u{202E}pin"), vec!["s1", "s2"]);
        assert_eq!(pins.toggle("s 3"), vec!["s1", "s2"]);

        let mut profile = MobileSettingsProfile::default();
        assert!(profile.set_default_agent_mode(" explore "));
        assert_eq!(profile.default_agent_mode, "Explore");
        assert!(!profile.set_default_agent_mode("root"));
        assert!(!profile.set_default_agent_mode("plan\u{202E}"));
        assert_eq!(profile.default_agent_mode, "Explore");

        let selects = profile.select_widgets(crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(selects[1].display_label, "Explore");

        assert!(profile.set_diff_style("SPLIT"));
        assert_eq!(profile.diff_style, "split");
        assert!(!profile.set_diff_style("side"));

        assert!(profile.set_reasoning_effort("HIGH"));
        assert_eq!(profile.reasoning_effort, "high");
        assert!(!profile.set_reasoning_effort("max"));
    }

    #[test]
    fn mobile_thread_hub_state_bounds_defaults_and_selection() {
        let mut hub = MobileThreadHubState::default();
        assert_eq!(hub.default_provider, "claude");
        assert_eq!(hub.default_env_mode, "worktree");
        assert_eq!(hub.default_prompt_delivery, "steer");
        assert_eq!(hub.control_plane_port, 3773);
        assert_eq!(hub.control_plane_port_offset, 0);
        assert_eq!(hub.effective_control_plane_port(), 3773);
        assert!(hub.auto_checkpoint_per_turn);
        assert_eq!(hub.default_pr_base_branch, "main");
        assert!(hub.show_byo_quota_telemetry);
        assert_eq!(hub.provider_filter, "all");
        assert!(hub.require_approval_for_new_devices);
        assert!(hub.t3_untrusted_hooks_blocked);

        let many: Vec<MobileThreadSummary> = (0..80)
            .map(|i| MobileThreadSummary {
                id: format!("thr-{i}"),
                title: format!("Thread {i}"),
                provider: if i % 2 == 0 {
                    "claude".to_owned()
                } else {
                    "codex".to_owned()
                },
                model: "default".to_owned(),
                env_mode: "worktree".to_owned(),
                turn_count: i,
                queued_count: 0,
            })
            .collect();
        hub.sync_threads(many);
        assert_eq!(hub.threads.len(), MAX_MOBILE_THREADS);
        assert_eq!(hub.active_thread_id.as_deref(), Some("thr-0"));
        assert!(hub.select_thread("thr-5"));
        assert_eq!(hub.active_thread_id.as_deref(), Some("thr-5"));
        assert!(!hub.select_thread("thr-missing"));
        assert_eq!(hub.cycle_default_provider(), "codex");
        assert_eq!(hub.toggle_env_mode(), "local");
        assert_eq!(hub.toggle_env_mode(), "worktree");
        assert_eq!(hub.toggle_prompt_delivery(), "queue");
        assert_eq!(hub.toggle_prompt_delivery(), "steer");
        assert!(!hub.toggle_auto_checkpoint());
        assert!(hub.toggle_auto_checkpoint());
        hub.set_port_offset(5_000);
        assert_eq!(hub.control_plane_port_offset, 1_000);
        assert_eq!(hub.effective_control_plane_port(), 4773);
        hub.control_plane_port = 0;
        assert_eq!(hub.effective_control_plane_port(), 4773);
        hub.set_provider_filter("codex");
        assert_eq!(hub.provider_filter, "codex");
        assert_eq!(hub.filtered_threads().len(), MAX_MOBILE_THREADS / 2);
        hub.set_provider_filter("unknown");
        assert_eq!(hub.provider_filter, "all");
        assert_eq!(hub.filtered_threads().len(), MAX_MOBILE_THREADS);
        hub.set_pending_device_approvals(3);
        assert_eq!(hub.pending_device_approvals, 3);
    }
}

#[cfg(test)]
mod mobile_delta_tests {
    use super::*;
    use srx_proto::{DeltaCommentDto, DeltaOpDto, DeltaSnapshotResp, DeltaWorktreeDto};

    #[test]
    fn mobile_delta_hub_syncs_sanitizes_blocks_kiosk_and_refuses_clouds() {
        let mut hub = MobileDeltaHubState::default();
        hub.sync_snapshot(&DeltaSnapshotResp {
            active_worktree_id: "vwt-1".to_owned(),
            worktrees: vec![DeltaWorktreeDto {
                id: "vwt-1".to_owned(),
                name: "main".to_owned(),
                base_op_id: 0,
                head_op_id: 1,
                parent_worktree_id: None,
                thread_id: "thread-1".to_owned(),
                active_files: vec!["src/lib.rs".to_owned()],
                materialized_git_branch: None,
            }],
            ops: vec![DeltaOpDto {
                op_id: 1,
                parent_op_ids: Vec::new(),
                thread_id: "thread-1".to_owned(),
                turn_id: 1,
                worktree_id: "vwt-1".to_owned(),
                author_kind: "agent".to_owned(),
                author_label: "local".to_owned(),
                acp_source: Some("srx".to_owned()),
                change_id_hex: "0".repeat(32),
                patch_hash_hex: "a".repeat(64),
                prompt_digest_hex: "b".repeat(64),
                file_path: "src/lib.rs".to_owned(),
                line_start: 1,
                line_end: 4,
                line_delta: 2,
                summary: "Clean\u{202E} edit".to_owned(),
                timestamp_ns: 10,
            }],
            comments: vec![DeltaCommentDto {
                id: 7,
                thread_id: "thread-1".to_owned(),
                file_path: "src/lib.rs".to_owned(),
                line_1based: 2,
                op_id: 1,
                author: "rev".to_owned(),
                body: "Check\u{202E} edge".to_owned(),
                resolved: false,
            }],
        });
        assert!(hub.select_worktree("vwt-1"));
        assert!(!hub.select_worktree("vwt-missing"));
        assert!(!hub.ops[0].summary.contains('\u{202E}'));
        assert!(!hub.comments[0].body.contains('\u{202E}'));
        assert!(
            hub.stage_comment_draft("src/lib.rs", 3, "lgtm", true)
                .is_err()
        );
        assert_eq!(
            hub.stage_comment_draft("src/lib.rs", 3, "lgtm", false).ok(),
            Some(1)
        );
        for bad in [
            "srx://thread/t1?relay=https://delta.dev/r",
            "srx://thread/t1?relay=https://api.zed.dev/r",
            "srx://thread/t1?relay=https://zed.industries/r",
            "srx://thread/t1?relay=http://127.0.0.1/r",
            "srx://thread/t1?relay=http://[::1]:8080/r",
            "srx://thread/t1?relay=https://169.254.169.254/latest",
            "srx://thread/t1?relay=https://ok@delta.dev/r",
            "srx://thread/../bad?relay=https://relay.example.org",
            "srx://thread/t1\u{202E}?relay=https://relay.example.org",
        ] {
            assert!(
                MobileDeltaHubState::validate_share_link(bad).is_err(),
                "expected refusal for {bad}"
            );
        }
        assert_eq!(
            MobileDeltaHubState::validate_share_link(
                "srx://thread/t1?relay=https://relay.example.org"
            )
            .ok(),
            Some(("t1".to_owned(), "https://relay.example.org".to_owned()))
        );
    }

    #[test]
    fn mobile_delta_hub_roundtrips_snapshot_json_and_preserves_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw = serde_json::json!({
            "active_worktree_id": "vwt-main",
            "worktrees": [
                {
                    "id": "vwt-main",
                    "name": "main",
                    "base_op_id": 0,
                    "head_op_id": 1,
                    "parent_worktree_id": null,
                    "thread_id": "thread-main",
                    "active_files": ["src/lib.rs"],
                    "materialized_git_branch": null
                },
                {
                    "id": "vwt-2",
                    "name": "exp-mobile",
                    "base_op_id": 1,
                    "head_op_id": 1,
                    "parent_worktree_id": "vwt-main",
                    "thread_id": "thread-main",
                    "active_files": ["src/lib.rs"],
                    "materialized_git_branch": null
                }
            ],
            "ops": [
                {
                    "op_id": 1,
                    "parent_op_ids": [],
                    "thread_id": "thread-main",
                    "turn_id": 1,
                    "worktree_id": "vwt-main",
                    "author_kind": "agent",
                    "author_label": "srxd",
                    "acp_source": "srx",
                    "change_id_hex": "0123456789abcdef0123456789abcdef",
                    "patch_hash_hex": "a".repeat(64),
                    "prompt_digest_hex": "b".repeat(64),
                    "file_path": "src/lib.rs",
                    "line_start": 1,
                    "line_end": 5,
                    "line_delta": 2,
                    "summary": "Mobile synced op",
                    "timestamp_ns": 100
                }
            ],
            "comments": [
                {
                    "id": 4,
                    "thread_id": "thread-main",
                    "file_path": "src/lib.rs",
                    "line_1based": 3,
                    "op_id": 1,
                    "author": "reviewer",
                    "body": "Resolved note",
                    "resolved": true
                }
            ]
        });
        let snap: DeltaSnapshotResp = serde_json::from_value(raw)?;
        let mut hub = MobileDeltaHubState::default();
        hub.sync_snapshot(&snap);
        assert_eq!(hub.active_worktree_id, "vwt-main");
        assert_eq!(hub.worktrees.len(), 2);
        assert!(hub.select_worktree("vwt-2"));
        assert_eq!(hub.active_worktree_id, "vwt-2");
        assert!(
            hub.stage_comment_draft("src/lib.rs", 3, "draft", true)
                .is_err()
        );
        assert_eq!(hub.stage_comment_draft("src/lib.rs", 3, "draft", false)?, 1);
        assert!(hub.comments.iter().any(|c| c.id == 4 && c.resolved));
        let encoded = serde_json::to_string(&hub)?;
        let decoded: MobileDeltaHubState = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, hub);
        Ok(())
    }
}

#[cfg(test)]
mod posture_tests {
    use super::*;
    use srx_kit::{
        AIRGAP_BADGE_LOCAL, PROXIMITY_BADGE_ACTIVE, PROXIMITY_CONTROLLER_POWER_DISCLOSURE,
        PROXIMITY_HOSTNAME_EXPOSURE_WARNING,
    };
    use srx_proto::HostRadioAdvisory;

    #[test]
    fn mobile_posture_defaults_and_enforces_airgap_override() -> Result<(), MobileError> {
        let mut posture = MobilePostureState::default();
        assert_eq!(posture.airgap.egress_tier, EgressTier::AirgapLocal);
        assert!(!posture.proximity.radio_active);
        assert_eq!(posture.posture_badges(), vec![AIRGAP_BADGE_LOCAL]);

        posture.apply_proximity(ProximitySurfaceView::active(3_600, None));
        assert!(!posture.proximity.radio_active);
        assert_eq!(posture.posture_badges(), vec![AIRGAP_BADGE_LOCAL]);

        // Untrusted JSON claiming AirgapLocal + active proximity/mesh must fail closed on decode.
        let forged = MobilePostureState {
            airgap: AirgapSurfaceView::from_posture(
                EgressTier::AirgapLocal,
                HostRadioAdvisory::Clear,
            ),
            proximity: ProximitySurfaceView::active(900, None),
            mesh: MeshBannerState {
                enabled: true,
                paused_until_ns: None,
                hold_reason: None,
                peers: Vec::new(),
            },
            optical_frontier: None,
        };
        let raw = forged.to_json_bytes()?;
        let sanitized = MobilePostureState::from_json_bytes(&raw)?;
        assert!(!sanitized.proximity.radio_active);
        assert!(!sanitized.mesh.enabled);
        assert_eq!(sanitized.mesh_badge_label(), None);
        assert_eq!(sanitized.posture_badges(), vec![AIRGAP_BADGE_LOCAL]);

        // Switching to LanVpnMesh allows active proximity with mandatory disclosures.
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Partial,
        ));
        posture.apply_proximity(ProximitySurfaceView::active(1_800, None));
        assert!(posture.proximity.radio_active);
        assert_eq!(
            posture.posture_badges(),
            vec!["LAN:MESH", PROXIMITY_BADGE_ACTIVE]
        );
        assert_eq!(
            posture.proximity.hostname_exposure_warning,
            PROXIMITY_HOSTNAME_EXPOSURE_WARNING
        );
        assert_eq!(
            posture.proximity.controller_power_disclosure,
            PROXIMITY_CONTROLLER_POWER_DISCLOSURE
        );

        let rt = MobilePostureState::from_json_bytes(&posture.to_json_bytes()?)?;
        assert_eq!(rt, posture);

        assert_eq!(
            MobilePostureState::sanitize_lane_b_preview("\x1b[31m+ok\x1b[0m\u{202E}txt\x00"),
            "+oktxt"
        );
        Ok(())
    }

    #[test]
    fn mobile_posture_sanitizes_badges_drops_invalid_sheets_and_fails_closed()
    -> Result<(), MobileError> {
        use srx_kit::{AirgapExportReceiptView, ProximityPairingSheetView};

        let mut posture = MobilePostureState::default();
        let mut airgap =
            AirgapSurfaceView::from_posture(EgressTier::LanVpnMesh, HostRadioAdvisory::Clear);
        airgap.badge_label = "\x1b[31mLAN\n:\rMESH\t!\u{202E}".to_owned();
        airgap.pending_receipt = Some(AirgapExportReceiptView {
            receipt_id: "-bad".to_owned(),
            issuer_key_id: "org:key".to_owned(),
            org_mdm_authorized: true,
            expires_in_secs: 60,
        });
        posture.apply_airgap(airgap);
        assert_eq!(posture.airgap.badge_label, "LAN:MESH!");
        assert!(posture.airgap.pending_receipt.is_none());

        let mut dirty_prox = ProximitySurfaceView::active(600, None);
        dirty_prox.badge_label = "\x1b[32mBLE\n:\rACTIVE\t\u{200B}".to_owned();
        dirty_prox.hostname_exposure_warning = "warn\x1b[31m!\u{202E}".to_owned();
        dirty_prox.pairing_sheet = Some(ProximityPairingSheetView {
            peer_short_fingerprint: "-bad".to_owned(),
            session_ttl_secs: 600,
            foreground_manual_only: true,
        });
        posture.apply_proximity(dirty_prox);
        assert_eq!(posture.proximity.badge_label, "BLE:ACTIVE");
        assert_eq!(posture.proximity.hostname_exposure_warning, "warn!");
        assert!(posture.proximity.pairing_sheet.is_none());

        let mut zero_ttl = ProximitySurfaceView::active(600, None);
        zero_ttl.ttl_remaining_secs = 0;
        posture.apply_proximity(zero_ttl);
        assert_eq!(posture.proximity, ProximitySurfaceView::disabled());

        let mut bad_posture = ProximitySurfaceView::active(600, None);
        bad_posture.posture = srx_proto::ProximityPosture::Disabled;
        posture.apply_proximity(bad_posture);
        assert_eq!(posture.proximity, ProximitySurfaceView::disabled());

        let mut bad_dtn = ProximitySurfaceView::active(600, None);
        bad_dtn.transport_mode = Some("l2cap_coc".to_owned());
        bad_dtn.spool_control = 2;
        bad_dtn.spool_bulk = 2;
        bad_dtn.spool_queued = 1;
        posture.apply_proximity(bad_dtn);
        assert_eq!(posture.proximity, ProximitySurfaceView::disabled());

        // JSON decode enforces the same sanitization and fail-closed normalization.
        let mut forged = MobilePostureState {
            airgap: AirgapSurfaceView::from_posture(
                EgressTier::LanVpnMesh,
                HostRadioAdvisory::Clear,
            ),
            proximity: ProximitySurfaceView::active(600, None),
            ..Default::default()
        };
        forged.airgap.badge_label = "LAN\n\x1b[31m:MESH".to_owned();
        forged.proximity.ttl_remaining_secs = 0;
        let decoded = MobilePostureState::from_json_bytes(&forged.to_json_bytes()?)?;
        assert_eq!(decoded.airgap.badge_label, "LAN:MESH");
        assert_eq!(decoded.proximity, ProximitySurfaceView::disabled());

        // Direct mutation of pub proximity fails closed across all read paths.
        posture.apply_proximity(ProximitySurfaceView::active(600, None));
        posture.proximity.ttl_remaining_secs = 0;
        assert_eq!(posture.posture_badges(), vec!["LAN:MESH!"]);
        assert_eq!(posture.posture_badge_lines(), vec!["LAN:MESH!".to_owned()]);
        assert_eq!(posture.dtn_spool_summary(), None);
        assert!(posture.proximity_disclosures().is_empty());
        assert!(
            posture
                .alert_banner_widget(crate::widgets::MobileSurfaceForm::Phone)
                .banner
                .contains("Posture Nominal")
        );
        assert_eq!(
            posture
                .tooltip_popover_widget(false, crate::widgets::MobileSurfaceForm::Phone)
                .title,
            "Posture Hint"
        );
        Ok(())
    }

    #[test]
    fn mobile_posture_restores_canonical_airgap_badge_and_normalizes_proximity_disclosures()
    -> Result<(), MobileError> {
        use srx_kit::ProximityPairingSheetView;

        let mut posture = MobilePostureState::default();
        for (tier, expected) in [
            (EgressTier::AirgapLocal, "AIRGAP:LOCAL"),
            (EgressTier::LanVpnMesh, "LAN:MESH"),
            (EgressTier::InternetRelay, "EGRESS:RELAY"),
        ] {
            for raw_label in ["", "\x1b[31m\n\r\t\u{202E}"] {
                let mut airgap = AirgapSurfaceView::from_posture(tier, HostRadioAdvisory::Clear);
                airgap.badge_label = raw_label.to_owned();
                posture.apply_airgap(airgap);
                assert_eq!(posture.airgap.badge_label, expected);

                let decoded = MobilePostureState::from_json_bytes(&posture.to_json_bytes()?)?;
                assert_eq!(decoded.airgap.badge_label, expected);
            }
        }

        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Clear,
        ));
        let mut spoofed = ProximitySurfaceView::disabled();
        spoofed.posture = srx_proto::ProximityPosture::PairedTeamDtn;
        spoofed.ttl_remaining_secs = 600;
        spoofed.badge_label = "BLE:SPOOF".to_owned();
        spoofed.pairing_sheet = Some(ProximityPairingSheetView {
            peer_short_fingerprint: "ABCD-1234".to_owned(),
            session_ttl_secs: 600,
            foreground_manual_only: true,
        });
        posture.apply_proximity(spoofed.clone());
        assert_eq!(posture.proximity, ProximitySurfaceView::disabled());

        let mut multiline = ProximitySurfaceView::active(600, None);
        multiline.badge_label = "\x1b[31mBLE:\nACTIVE\r\t\u{202E}".to_owned();
        multiline.hostname_exposure_warning = "0x2A00\nwarn\r\t\u{202E}".to_owned();
        multiline.controller_power_disclosure = "ctrl\npower\r\t".to_owned();
        multiline.oversize_fallback_hint = "srx\nbundle\r\t".to_owned();
        posture.apply_proximity(multiline);
        assert_eq!(posture.proximity.badge_label, "BLE:ACTIVE");
        assert_eq!(posture.proximity.hostname_exposure_warning, "0x2A00warn");
        assert_eq!(posture.proximity.controller_power_disclosure, "ctrlpower");
        assert_eq!(posture.proximity.oversize_fallback_hint, "srxbundle");

        let wire = [2u8, 5, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0];
        posture.proximity.hostname_exposure_warning = "0x2A00\nwire\r\t\u{202E}".to_owned();
        posture.apply_dtn_telemetry_wire(&wire)?;
        assert_eq!(posture.proximity.hostname_exposure_warning, "0x2A00wire");

        let disclosures = posture.proximity_disclosures();
        assert_eq!(disclosures.len(), 5);
        assert!(disclosures.iter().all(|d| !d.contains(['\n', '\r', '\t'])));

        let mut emptied_badge = ProximitySurfaceView::active(600, None);
        emptied_badge.badge_label = "\x1b[31m\n\r\t\u{202E}".to_owned();
        posture.apply_proximity(emptied_badge);
        assert_eq!(posture.proximity, ProximitySurfaceView::disabled());

        let mut emptied_disclosure = ProximitySurfaceView::active(600, None);
        emptied_disclosure.controller_power_disclosure = "\x1b[31m\n\r\t".to_owned();
        posture.apply_proximity(emptied_disclosure);
        assert_eq!(posture.proximity, ProximitySurfaceView::disabled());

        let forged = MobilePostureState {
            airgap: AirgapSurfaceView::from_posture(
                EgressTier::LanVpnMesh,
                HostRadioAdvisory::Clear,
            ),
            proximity: spoofed,
            ..Default::default()
        };
        let decoded = MobilePostureState::from_json_bytes(&forged.to_json_bytes()?)?;
        assert_eq!(decoded.proximity, ProximitySurfaceView::disabled());
        Ok(())
    }

    #[test]
    fn mobile_posture_mesh_enforces_airgap_override_sanitizes_peers_and_keeps_abi_frozen()
    -> Result<(), MobileError> {
        use srx_kit::MeshPeerBadge;
        use srx_proto::MeshTrustTier;

        let active = MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![MeshPeerBadge {
                peer_short_id: "\x1b[31mdeadbeef\x1b[0m\u{202E}".to_owned(),
                trust_tier: MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("gpu\x00-0".to_owned()),
            }],
        };

        // Default AirgapLocal blocks apply_mesh and forged JSON decode.
        let mut posture = MobilePostureState::default();
        posture.apply_mesh(active.clone());
        assert!(!posture.mesh.enabled);
        assert_eq!(posture.mesh_badge_label(), None);

        // Switching to LanVpnMesh sanitizes peer labels and exposes MESH:1P.
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Partial,
        ));
        posture.apply_mesh(active.clone());
        assert_eq!(posture.mesh_badge_label().as_deref(), Some("MESH:1P"));
        assert_eq!(posture.mesh.peers[0].peer_short_id, "deadbeef");
        assert_eq!(
            posture.mesh.peers[0].active_device.as_deref(),
            Some("gpu-0")
        );

        let rt = MobilePostureState::from_json_bytes(&posture.to_json_bytes()?)?;
        assert_eq!(rt.mesh_badge_label().as_deref(), Some("MESH:1P"));
        assert_eq!(rt.mesh.peers[0].peer_short_id, "deadbeef");

        let mut paused = active;
        paused.paused_until_ns = Some(42);
        posture.apply_mesh(paused);
        assert_eq!(posture.mesh_badge_label().as_deref(), Some("MESH:PAUSED"));

        // Switching back to AirgapLocal clears mesh state immediately.
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::AirgapLocal,
            HostRadioAdvisory::Clear,
        ));
        assert!(!posture.mesh.enabled);
        assert!(posture.mesh.peers.is_empty());
        assert_eq!(posture.mesh_badge_label(), None);

        // Legacy JSON without "mesh" field decodes cleanly via #[serde(default)].
        let mut legacy_val: serde_json::Value =
            serde_json::from_slice(&posture.to_json_bytes()?)
                .map_err(|e| MobileError::Codec(format!("parse posture json: {e}")))?;
        if let Some(obj) = legacy_val.as_object_mut() {
            obj.remove("mesh");
        }
        let legacy = serde_json::to_vec(&legacy_val)
            .map_err(|e| MobileError::Codec(format!("encode legacy json: {e}")))?;
        let decoded_legacy = MobilePostureState::from_json_bytes(&legacy)?;
        assert!(!decoded_legacy.mesh.enabled);
        assert_eq!(crate::SRX_MOBILE_ABI_VERSION, 1);
        Ok(())
    }

    #[test]
    fn mobile_proximity_disclosures_and_dtn_spool_enforce_bounds() -> Result<(), MobileError> {
        let mut posture = MobilePostureState::default();
        assert!(posture.proximity_disclosures().is_empty());
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Partial,
        ));
        posture.apply_proximity(ProximitySurfaceView::active(600, None));
        let lines = posture.proximity_disclosures();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("0x2A00"));
        assert!(lines[1].contains("Bluetooth controller"));
        assert!(lines[2].contains("600s"));
        assert!(lines[3].contains("srx bundle export --change <id>"));

        posture.apply_proximity(ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("gatt".to_owned()),
            3,
            1,
            2,
            0,
        ));
        assert_eq!(
            posture.dtn_spool_summary().as_deref(),
            Some("[BLE:GATT] q=3 ctrl=1 bulk=2 tomb=0")
        );
        let tel_lines = posture.proximity_disclosures();
        assert_eq!(tel_lines.len(), 5);
        assert_eq!(tel_lines[4], "[BLE:GATT] q=3 ctrl=1 bulk=2 tomb=0");

        let mut spool = MobileDtnSpoolQueue::default();
        let now_ns = 1_000_000i64;
        assert_eq!(spool.control_and_bulk_counts(), (0, 0));
        // AirgapLocal rejects enqueue.
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [1u8; 16],
                        payload: b"a".to_vec(),
                        expires_ns: now_ns + 500,
                    },
                    EgressTier::AirgapLocal,
                    now_ns,
                )
                .is_err()
        );
        // Expired rejects.
        assert!(matches!(
            spool.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: [2u8; 16],
                    payload: b"a".to_vec(),
                    expires_ns: now_ns,
                },
                EgressTier::LanVpnMesh,
                now_ns,
            ),
            Err(MobileError::PairingExpired)
        ));
        // Oversize rejects.
        assert!(matches!(
            spool.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: [3u8; 16],
                    payload: vec![0u8; MOBILE_DTN_MAX_ITEM_BYTES + 1],
                    expires_ns: now_ns + 500,
                },
                EgressTier::LanVpnMesh,
                now_ns,
            ),
            Err(MobileError::PushBoxTooLarge { .. })
        ));
        // Valid enqueue + replay reject.
        let item = MobileDtnSpoolItem {
            envelope_id: [4u8; 16],
            payload: vec![0x42u8; 64],
            expires_ns: now_ns + 500,
        };
        spool.enqueue(item.clone(), EgressTier::LanVpnMesh, now_ns)?;
        assert_eq!(spool.len(), 1);
        assert_eq!(spool.total_bytes(), 64);
        assert_eq!(spool.control_and_bulk_counts(), (1, 0));
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [9u8; 16],
                payload: vec![0x99u8; 4_097],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        assert_eq!(spool.control_and_bulk_counts(), (1, 1));
        assert!(matches!(
            spool.enqueue(item, EgressTier::LanVpnMesh, now_ns),
            Err(MobileError::NonceReplayed)
        ));
        // Clear on airgap/suspend zeroes buffer and drops entries.
        spool.clear_on_airgap_or_suspend();
        assert!(spool.is_empty());
        assert_eq!(spool.total_bytes(), 0);
        // TTL eviction works.
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [5u8; 16],
                payload: vec![0x11u8; 16],
                expires_ns: now_ns + 100,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        assert_eq!(spool.evict_expired(now_ns + 200), 1);
        assert!(spool.is_empty());

        // Reject invalid timestamp, zero envelope id, and empty payload.
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [6u8; 16],
                        payload: vec![1u8; 8],
                        expires_ns: 100,
                    },
                    EgressTier::LanVpnMesh,
                    0,
                )
                .is_err()
        );
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [0u8; 16],
                        payload: vec![1u8; 8],
                        expires_ns: now_ns + 500,
                    },
                    EgressTier::LanVpnMesh,
                    now_ns,
                )
                .is_err()
        );
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [7u8; 16],
                        payload: Vec::new(),
                        expires_ns: now_ns + 500,
                    },
                    EgressTier::LanVpnMesh,
                    now_ns,
                )
                .is_err()
        );

        // Control (<= 4 KiB) preempts earlier Bulk (> 4 KiB) in pop_next_prioritized.
        let bulk_id = [0xA1u8; 16];
        let ctrl_id = [0xB2u8; 16];
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: bulk_id,
                payload: vec![0xBBu8; 4_200],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: ctrl_id,
                payload: vec![0xCCu8; 64],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;

        // Surface view attaches live telemetry only when radio is active with valid transport.
        let active_view = ProximitySurfaceView::active(60, None);
        let l2cap_view = spool.to_surface_view(&active_view, "l2cap_coc");
        assert_eq!(l2cap_view.transport_mode.as_deref(), Some("l2cap_coc"));
        assert_eq!(l2cap_view.spool_queued, 2);
        assert_eq!(l2cap_view.spool_control, 1);
        assert_eq!(l2cap_view.spool_bulk, 1);
        assert_eq!(l2cap_view.spool_tombstones, 0);
        let disabled_view = spool.to_surface_view(&ProximitySurfaceView::disabled(), "l2cap_coc");
        assert_eq!(disabled_view.transport_mode, None);
        let bad_transport_view = spool.to_surface_view(&active_view, "bluetooth_classic");
        assert_eq!(bad_transport_view.transport_mode, None);

        let first = spool.pop_next_prioritized(now_ns);
        assert_eq!(first.as_ref().map(|i| i.envelope_id), Some(ctrl_id));
        assert_eq!(spool.len(), 1);
        assert_eq!(spool.total_bytes(), 4_200);

        // Tombstone rejects zero id, purges buffered bulk item, and blocks replay.
        assert!(!spool.mark_tombstoned([0u8; 16]));
        assert!(spool.mark_tombstoned(bulk_id));
        assert!(spool.is_empty());
        assert_eq!(spool.total_bytes(), 0);
        assert_eq!(spool.tombstone_count(), 1);
        assert!(matches!(
            spool.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: bulk_id,
                    payload: vec![0xBBu8; 4_200],
                    expires_ns: now_ns + 500,
                },
                EgressTier::LanVpnMesh,
                now_ns,
            ),
            Err(MobileError::NonceReplayed)
        ));
        spool.clear_on_airgap_or_suspend();
        assert_eq!(spool.tombstone_count(), 0);
        Ok(())
    }

    #[test]
    fn mobile_dtn_telemetry_binary_wire_matches_trinity_format_and_fails_closed()
    -> Result<(), MobileError> {
        let mut spool = MobileDtnSpoolQueue::default();
        let now_ns = 1_000_000i64;
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [0x11u8; 16],
                payload: vec![0xAAu8; 64],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [0x22u8; 16],
                payload: vec![0xBBu8; 4_200],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        assert!(spool.mark_tombstoned([0x33u8; 16]));

        let l2cap_wire =
            spool.encode_telemetry_wire(EgressTier::LanVpnMesh, true, Some("l2cap_coc"))?;
        assert_eq!(l2cap_wire.len(), MOBILE_DTN_TELEMETRY_WIRE_BYTES);
        assert_eq!(l2cap_wire[0], MOBILE_DTN_WIRE_L2CAP_COC);
        assert_eq!(&l2cap_wire[1..5], &2u32.to_le_bytes());
        assert_eq!(&l2cap_wire[5..9], &1u32.to_le_bytes());
        assert_eq!(&l2cap_wire[9..13], &1u32.to_le_bytes());
        assert_eq!(&l2cap_wire[13..17], &1u32.to_le_bytes());

        let gatt_wire = spool.encode_telemetry_wire(EgressTier::LanVpnMesh, true, Some("gatt"))?;
        assert_eq!(gatt_wire[0], MOBILE_DTN_WIRE_GATT);

        assert_eq!(
            spool.encode_telemetry_wire(EgressTier::AirgapLocal, true, Some("l2cap_coc"))?,
            [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]
        );
        assert_eq!(
            spool.encode_telemetry_wire(EgressTier::LanVpnMesh, false, Some("l2cap_coc"))?,
            [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]
        );
        assert_eq!(
            spool.encode_telemetry_wire(EgressTier::LanVpnMesh, true, None)?,
            [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]
        );
        assert!(
            spool
                .encode_telemetry_wire(EgressTier::LanVpnMesh, true, Some("wifi_direct"))
                .is_err()
        );

        let mut posture = MobilePostureState::default();
        posture.apply_dtn_telemetry_wire(&l2cap_wire)?;
        assert_eq!(posture.dtn_spool_summary(), None);
        assert_eq!(
            posture.dtn_telemetry_wire()?,
            [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]
        );

        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Clear,
        ));
        posture.apply_dtn_telemetry_wire(&l2cap_wire)?;
        assert_eq!(posture.dtn_spool_summary(), None);

        posture.apply_proximity(ProximitySurfaceView::active(600, None));
        posture.apply_dtn_telemetry_wire(&l2cap_wire)?;
        assert_eq!(
            posture.dtn_spool_summary().as_deref(),
            Some("[BLE:L2CAP] q=2 ctrl=1 bulk=1 tomb=1")
        );
        assert_eq!(posture.dtn_telemetry_wire()?, l2cap_wire);

        posture.apply_dtn_telemetry_wire(&[0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES])?;
        assert_eq!(
            posture.dtn_telemetry_wire()?,
            [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES]
        );
        assert_eq!(posture.proximity.transport_mode, None);
        assert_eq!(posture.proximity.spool_queued, 0);
        assert_eq!(posture.proximity.spool_control, 0);
        assert_eq!(posture.proximity.spool_bulk, 0);
        assert_eq!(posture.proximity.spool_tombstones, 0);
        assert_eq!(
            posture.dtn_spool_summary().as_deref(),
            Some("[BLE:GATT] q=0 ctrl=0 bulk=0 tomb=0")
        );

        let mut bad_mode = l2cap_wire;
        bad_mode[0] = 9;
        let mut bad_disabled = [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES];
        bad_disabled[1..5].copy_from_slice(&1u32.to_le_bytes());
        let mut bad_overflow = l2cap_wire;
        bad_overflow[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
        bad_overflow[9..13].copy_from_slice(&1u32.to_le_bytes());
        let mut bad_queued = l2cap_wire;
        bad_queued[1..5].copy_from_slice(&1u32.to_le_bytes());
        let trailing = [0u8; MOBILE_DTN_TELEMETRY_WIRE_BYTES + 1];
        for bad in [
            &l2cap_wire[..16],
            &trailing[..],
            &bad_mode[..],
            &bad_disabled[..],
            &bad_overflow[..],
            &bad_queued[..],
        ] {
            assert!(posture.apply_dtn_telemetry_wire(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn mobile_posture_preserves_zero_rf_optical_frontier_across_airgap_and_rejects_forged_json()
    -> Result<(), MobileError> {
        let mut posture = MobilePostureState::default();
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        ));
        let sheet =
            OpticalFrontierSurfaceView::try_new("ws-airgap-22", "aaaaaaaaaaaa", 3, true, false)
                .map_err(MobileError::Codec)?;
        posture.apply_optical_frontier(sheet)?;
        assert_eq!(
            posture.optical_frontier_summary().as_deref(),
            Some("[QR:3/3 SIG:VERIFIED] ws-airgap-22 @ aaaaaaaaaaaa")
        );
        // Idle BLE radio without explicit daemon transport telemetry omits [BLE:GATT].
        posture.apply_proximity(ProximitySurfaceView::active(1800, None));
        let idle_ble_lines = posture.posture_badge_lines();
        assert!(idle_ble_lines.iter().any(|l| l == "BLE:ACTIVE"));
        assert!(!idle_ble_lines.iter().any(|l| l.contains("[BLE:GATT]")));

        // Active proximity, DTN telemetry, and compute mesh appear outside AirgapLocal.
        let active_ble = ProximitySurfaceView::active(1800, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            4,
            1,
            2,
            1,
        );
        posture.apply_proximity(active_ble);
        let mesh_banner = MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![srx_kit::MeshPeerBadge {
                peer_short_id: "peer-1".to_owned(),
                trust_tier: srx_proto::MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("gpu".to_owned()),
            }],
        };
        posture.apply_mesh(mesh_banner);
        let lan_lines = posture.posture_badge_lines();
        assert!(lan_lines.iter().any(|l| l == "LAN:MESH"));
        assert!(lan_lines.iter().any(|l| l == "BLE:ACTIVE"));
        assert!(lan_lines.iter().any(|l| l.contains("[BLE:L2CAP]")));
        assert!(
            lan_lines
                .iter()
                .any(|l| l == "[QR:3/3 SIG:VERIFIED] ws-airgap-22 @ aaaaaaaaaaaa")
        );

        // Switching to AirgapLocal preserves zero-RF optical QR sheet and enforces AIRGAP flag,
        // while suppressing BLE, mesh, and DTN spool badges.
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        ));
        assert_eq!(
            posture.optical_frontier_summary().as_deref(),
            Some("[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-22 @ aaaaaaaaaaaa")
        );
        let airgap_lines = posture.posture_badge_lines();
        assert_eq!(
            airgap_lines,
            vec![
                "AIRGAP:LOCAL".to_owned(),
                "[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-22 @ aaaaaaaaaaaa".to_owned(),
            ]
        );

        // Round-trip JSON preserves valid sheet with synced airgap flag.
        let wire = posture.to_json_bytes()?;
        let decoded = MobilePostureState::from_json_bytes(&wire)?;
        assert_eq!(
            decoded.optical_frontier_summary().as_deref(),
            Some("[QR:3/3 SIG:VERIFIED AIRGAP] ws-airgap-22 @ aaaaaaaaaaaa")
        );

        // Forged JSON containing unsafe workspace_id is dropped fail-closed.
        let mut forged: serde_json::Value =
            serde_json::from_slice(&wire).map_err(|e| MobileError::Codec(e.to_string()))?;
        forged["optical_frontier"]["workspace_id"] = serde_json::json!("ws<script>");
        let forged_bytes =
            serde_json::to_vec(&forged).map_err(|e| MobileError::Codec(e.to_string()))?;
        let cleaned = MobilePostureState::from_json_bytes(&forged_bytes)?;
        assert!(cleaned.optical_frontier.is_none());

        // Invalid sheet rejected by apply_optical_frontier without mutating posture.
        let bad_sheet = OpticalFrontierSurfaceView {
            workspace_id: "ws-bad\u{202E}".to_owned(),
            repo_head_short: "deadbeef".to_owned(),
            frame_count: 1,
            signature_verified: true,
            airgap_enforced: true,
        };
        assert!(posture.apply_optical_frontier(bad_sheet).is_err());
        assert!(posture.optical_frontier.is_some());

        posture.clear_optical_frontier();
        assert!(posture.optical_frontier_summary().is_none());

        // Direct pub-field mutation to forged sheets fails closed in summary and badge lines.
        posture.optical_frontier = Some(OpticalFrontierSurfaceView {
            workspace_id: "ws<script>".to_owned(),
            repo_head_short: "deadbeef".to_owned(),
            frame_count: 1,
            signature_verified: true,
            airgap_enforced: true,
        });
        assert!(posture.optical_frontier_summary().is_none());
        assert!(
            !posture
                .posture_badge_lines()
                .iter()
                .any(|l| l.contains("[QR:"))
        );
        posture.optical_frontier = Some(OpticalFrontierSurfaceView {
            workspace_id: "ws-01".to_owned(),
            repo_head_short: "deadbeef".to_owned(),
            frame_count: 0,
            signature_verified: true,
            airgap_enforced: true,
        });
        assert!(posture.optical_frontier_summary().is_none());
        assert!(
            !posture
                .posture_badge_lines()
                .iter()
                .any(|l| l.contains("[QR:"))
        );
        Ok(())
    }

    #[test]
    fn mobile_optical_frontier_summary_reflects_live_airgap_override() {
        let mut posture = MobilePostureState::default();
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Clear,
        ));
        let sheet = OpticalFrontierSurfaceView {
            workspace_id: "sharbh-main".to_owned(),
            repo_head_short: "e2bd4ded".to_owned(),
            frame_count: 2,
            signature_verified: false,
            airgap_enforced: false,
        };
        assert!(posture.apply_optical_frontier(sheet).is_ok());

        let before = posture.optical_frontier_summary().unwrap_or_default();
        assert!(!before.contains(" AIRGAP"));
        assert!(
            !posture
                .posture_badge_lines()
                .iter()
                .any(|l| l.contains(" AIRGAP"))
        );

        posture.airgap.egress_tier = EgressTier::AirgapLocal;
        let after = posture.optical_frontier_summary().unwrap_or_default();
        assert!(after.contains(" AIRGAP"));
        assert!(
            posture
                .posture_badge_lines()
                .iter()
                .any(|l| l.contains(" AIRGAP"))
        );
    }

    #[test]
    fn mobile_posture_read_paths_reject_blank_badges_disclosures_and_disabled_mesh_toasts() {
        let mut posture = MobilePostureState::default();
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Clear,
        ));
        posture.apply_proximity(ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            5,
            2,
            3,
            1,
        ));
        posture.proximity.badge_label = "   ".to_owned();
        assert!(!posture.posture_badges().iter().any(|b| b.trim().is_empty()));
        assert!(
            !posture
                .posture_badge_lines()
                .iter()
                .any(|l| l.trim().is_empty() || l.contains("BLE:L2CAP"))
        );

        posture.proximity.hostname_exposure_warning = "   ".to_owned();
        assert!(posture.proximity_disclosures().is_empty());

        posture.mesh = MeshBannerState {
            enabled: false,
            paused_until_ns: None,
            hold_reason: Some(srx_proto::HoldReason::DonorPreempted),
            peers: Vec::new(),
        };
        assert!(posture.status_toast_widget(false).toasts.is_empty());

        posture.mesh = MeshBannerState {
            enabled: true,
            paused_until_ns: Some(0),
            hold_reason: None,
            peers: Vec::new(),
        };
        assert!(posture.status_toast_widget(false).toasts.is_empty());

        posture.mesh.paused_until_ns = Some(42);
        let toasts = posture.status_toast_widget(false).toasts;
        assert_eq!(toasts.len(), 1);
        assert_eq!(toasts[0].message, "Mesh paused");
    }

    #[test]
    fn mobile_posture_read_paths_fail_closed_on_direct_dtn_and_badge_mutation() {
        let mut posture = MobilePostureState::default();
        posture.airgap.badge_label = "AIRGAP\n\u{202E}".to_owned();
        assert_eq!(posture.posture_badges(), vec![srx_kit::AIRGAP_BADGE_LOCAL]);
        assert_eq!(
            posture.posture_badge_lines(),
            vec![srx_kit::AIRGAP_BADGE_LOCAL.to_owned()]
        );

        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Clear,
        ));
        let active_dtn = ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("l2cap_coc".to_owned()),
            5,
            2,
            3,
            1,
        );

        // Unknown transport_mode fails closed across read paths.
        posture.apply_proximity(active_dtn.clone());
        posture.proximity.transport_mode = Some("mesh_spoof".to_owned());
        assert!(!posture.posture_badges().contains(&"BLE:ACTIVE"));
        assert_eq!(posture.dtn_spool_summary(), None);
        assert!(posture.proximity_disclosures().is_empty());

        // Under-queued DTN counters fail closed across read paths.
        posture.apply_proximity(active_dtn.clone());
        posture.proximity.spool_queued = 1;
        assert!(!posture.posture_badges().contains(&"BLE:ACTIVE"));
        assert_eq!(posture.dtn_spool_summary(), None);
        assert!(posture.proximity_disclosures().is_empty());

        // Overflowing DTN counters fail closed across read paths.
        posture.apply_proximity(active_dtn.clone());
        posture.proximity.spool_control = u32::MAX;
        posture.proximity.spool_bulk = 1;
        posture.proximity.spool_queued = u32::MAX;
        assert!(!posture.posture_badges().contains(&"BLE:ACTIVE"));
        assert_eq!(posture.dtn_spool_summary(), None);
        assert!(posture.proximity_disclosures().is_empty());

        // Emptied mandatory disclosure suppresses all disclosures.
        posture.apply_proximity(active_dtn.clone());
        posture.proximity.hostname_exposure_warning = "\x1b[31m\n\r\t\u{202E}".to_owned();
        assert!(posture.proximity_disclosures().is_empty());

        // Emptied proximity badge omits both BLE badge and DTN spool line.
        posture.apply_proximity(active_dtn);
        posture.proximity.badge_label = "\x1b[31m\n\r\t\u{202E}".to_owned();
        let lines = posture.posture_badge_lines();
        assert!(!lines.iter().any(|l| l.contains("BLE:")));
        assert!(!lines.iter().any(|l| l.contains("q=5")));
    }
}

#[cfg(test)]
mod ux_parity_tests {
    use super::*;
    use crate::TvResolution;

    #[test]
    fn tv_focus_controller_rail_memory_restores_per_row_column_and_clamps()
    -> Result<(), MobileError> {
        let mut tv = TvFocusController::new(
            TvSafeArea {
                resolution: TvResolution::Uhd4k,
                overscan_margin_pct: 5,
            },
            4,
            3,
        );
        // Move to (row 0, col 3) via rail stepping.
        let _ = tv.step_rail(DpadDirection::Right)?;
        let _ = tv.step_rail(DpadDirection::Right)?;
        let idx = tv.step_rail(DpadDirection::Right)?;
        assert_eq!((tv.focus_row, tv.focus_col, idx), (0, 3, 3));
        assert_eq!(tv.last_col_for_row(0), Some(3));

        // Step down to row 1 (inherits col 3), then move left to col 1.
        let _ = tv.step_rail(DpadDirection::Down)?;
        assert_eq!((tv.focus_row, tv.focus_col), (1, 3));
        let _ = tv.step_rail(DpadDirection::Left)?;
        let _ = tv.step_rail(DpadDirection::Left)?;
        assert_eq!((tv.focus_row, tv.focus_col), (1, 1));
        assert_eq!(tv.last_col_for_row(1), Some(1));

        // Step back up to row 0: restores remembered col 3.
        let _ = tv.step_rail(DpadDirection::Up)?;
        assert_eq!((tv.focus_row, tv.focus_col), (0, 3));

        // Original spatial `step` moves vertically without restoring row memory.
        let _ = tv.step(DpadDirection::Down)?;
        assert_eq!((tv.focus_row, tv.focus_col), (1, 3));

        tv.clear_row_memory();
        assert_eq!(tv.last_col_for_row(0), None);
        assert_eq!(tv.last_col_for_row(1), None);
        Ok(())
    }

    #[test]
    fn mobile_diff_triage_sorts_by_risk_autofolds_boilerplate_and_resists_json_downgrade()
    -> Result<(), MobileError> {
        let diff = "\
diff --git a/Cargo.lock b/Cargo.lock
@@ -1 +1 @@
+checksum = \"abc\"
diff --git a/src/lib.rs b/src/lib.rs
@@ -1 +1 @@
+pub fn \x1b[32mok\x1b[0m\u{202E}() {}
diff --git a/policies/main.cedar b/policies/main.cedar
@@ -1 +1 @@
+permit(principal);
";
        let mut triage = MobileDiffTriageState::from_unified_diff(diff);
        assert_eq!(triage.risk_counts(), (1, 1, 1));
        assert_eq!(triage.sections[0].path, "policies/main.cedar");
        assert_eq!(triage.sections[0].risk_label, "HIGH");
        assert!(!triage.sections[0].folded);
        assert_eq!(triage.sections[1].path, "src/lib.rs");
        assert!(!triage.sections[1].folded);
        assert!(triage.sections[1].lines[2].contains("ok()"));
        assert!(!triage.sections[1].lines[2].contains('\u{202E}'));
        assert_eq!(triage.sections[2].path, "Cargo.lock");
        assert_eq!(triage.sections[2].risk_label, "AUTO-FOLD");
        assert!(triage.sections[2].folded);

        assert!(!triage.toggle_fold(2));
        triage.fold_boilerplate();
        assert!(triage.sections[2].folded);
        triage.expand_all();
        assert!(!triage.sections[2].folded);

        // Forged JSON downgrading cedar risk label to "STD" must be recomputed back to "HIGH".
        let mut forged = triage.clone();
        forged.sections[0].risk_label = "STD".to_owned();
        let rt = MobileDiffTriageState::from_json_bytes(&forged.to_json_bytes()?)?;
        assert_eq!(rt.sections[0].risk_label, "HIGH");
        Ok(())
    }

    #[test]
    fn mobile_ambient_usage_formats_alerts_and_resists_json_alert_spoof() -> Result<(), MobileError>
    {
        let ok = MobileAmbientUsageState::from_usage(800, 100, 100_000, 500_000, "closed");
        assert_eq!(ok.badge_label, "900 tok · $0.10/$0.50");
        assert!(!ok.alert);

        let near_cap = MobileAmbientUsageState::from_usage(10_000, 2_500, 420_000, 500_000, "ok");
        assert_eq!(near_cap.badge_label, "12.5k tok · $0.42/$0.50");
        assert!(near_cap.alert);

        let resp = srx_proto::UsageSummaryResp {
            active_model: "local".to_owned(),
            prompt_tokens: 1_500_000,
            completion_tokens: 0,
            total_usd_micros: 1_230_000,
            task_usd_cap_micros: 0,
            campaign_usd_cap_micros: 0,
            active_sessions: 1,
            active_schedules: 0,
            circuit_breaker_state: "open".to_owned(),
        };
        let mut open = MobileAmbientUsageState::from_usage_resp(&resp);
        assert_eq!(open.badge_label, "1.5M tok · $1.23 [OPEN]");
        assert!(open.alert);

        // Forged JSON setting alert = false must fail closed on decode.
        open.alert = false;
        open.badge_label = "spoofed".to_owned();
        let rt = MobileAmbientUsageState::from_json_bytes(&open.to_json_bytes()?)?;
        assert!(rt.alert);
        assert_eq!(rt.badge_label, "1.5M tok · $1.23 [OPEN]");
        Ok(())
    }

    #[test]
    fn mobile_plan_checklist_sanitizes_navigates_and_enforces_taint_gate() -> Result<(), MobileError>
    {
        let mut checklist = MobilePlanChecklistState::new(
            vec![
                MobilePlanStep {
                    id: "s1\x00".to_owned(),
                    op_tag: "[CREATE]".to_owned(),
                    summary: "\x1b[31mAdd policy\x1b[0m\u{202E}".to_owned(),
                    selected: true,
                },
                MobilePlanStep {
                    id: "s2".to_owned(),
                    op_tag: "[PATCH]".to_owned(),
                    summary: "Update docs".to_owned(),
                    selected: false,
                },
            ],
            true,
        );
        assert_eq!(checklist.steps[0].id, "s1");
        assert_eq!(checklist.steps[0].summary, "Add policy");
        assert_eq!(checklist.selected_count(), 1);
        assert!(!checklist.can_apply());

        checklist.move_cursor(-1);
        assert_eq!(checklist.cursor, 1);
        assert_eq!(checklist.toggle_cursor(), Some(true));
        assert_eq!(checklist.selected_ids(), vec!["s1", "s2"]);

        checklist.confirm_declassification();
        assert!(checklist.can_apply());

        checklist.clear_all();
        assert!(!checklist.can_apply());
        checklist.select_all();
        assert!(checklist.can_apply());

        let rt = MobilePlanChecklistState::from_json_bytes(&checklist.to_json_bytes()?)?;
        assert_eq!(rt, checklist);
        Ok(())
    }
}

#[cfg(test)]
mod antigravity_companion_tests {
    use super::*;

    #[test]
    fn browser_guard_blocks_vault_and_non_http() {
        assert!(MobileBrowserGuard::validate_url("https://example.com/docs").is_ok());
        assert!(MobileBrowserGuard::validate_url("https://vault.bitwarden.com").is_err());
        assert!(MobileBrowserGuard::validate_url("https://sub.1password.com/login").is_err());
        assert!(MobileBrowserGuard::validate_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn mobile_settings_tighten_only_on_untrusted_workspace() {
        let mut s = AntigravityMobileSettings::default();
        let loosen = AntigravityMobileSettings {
            preset: "auto".to_owned(),
            sandbox_enabled: false,
            non_workspace_file_access: "allow".to_owned(),
            internet_access: "allow".to_owned(),
            ..AntigravityMobileSettings::default()
        };
        s.apply_clamped(&loosen, false);
        assert_eq!(s.preset, "request_review");
        assert!(s.sandbox_enabled);
        assert_eq!(s.non_workspace_file_access, "ask");
        assert_eq!(s.internet_access, "ask");

        let tighten = AntigravityMobileSettings {
            preset: "strict".to_owned(),
            non_workspace_file_access: "deny".to_owned(),
            ..AntigravityMobileSettings::default()
        };
        s.apply_clamped(&tighten, false);
        assert_eq!(s.preset, "strict");
        assert_eq!(s.non_workspace_file_access, "deny");
        assert_eq!(ANTIGRAVITY_MOBILE_WORKFLOWS.len(), 12);
    }
}

#[cfg(test)]
mod morph_tests {
    use super::*;

    #[test]
    fn mobile_morph_state_enforces_battery_thermal_and_tv_readonly() {
        let mut phone = MobileMorphState::new(SurfaceKind::Mobile);
        assert!((phone.active_intent().profile as u8) <= (FidelityProfile::Balanced as u8));

        // On AC with 120 Hz, Nominal thermal, and 6 GiB RAM, stability promotes to Layered.
        let _ = phone.update_device_telemetry(
            120_000,
            PowerSource::Ac,
            ThermalLevel::Nominal,
            Some(6 * 1024 * 1024 * 1024),
            0,
        );
        let promoted = phone.evaluate(6_000);
        assert_eq!(promoted.profile, FidelityProfile::Layered);

        // Sustained slow frames demote below Layered.
        let mut now_ms = 6_250u64;
        while now_ms <= 11_250 {
            let _ = phone.record_frame_time_us(30_000, now_ms);
            now_ms += 250;
        }
        assert!((phone.active_intent().profile as u8) < (FidelityProfile::Layered as u8));

        // ThermalLevel::Serious drops immediately to Flat.
        let thermal = phone.update_device_telemetry(
            120_000,
            PowerSource::Ac,
            ThermalLevel::Serious,
            Some(6 * 1024 * 1024 * 1024),
            12_000,
        );
        assert_eq!(thermal.profile, FidelityProfile::Flat);

        // TV kiosk stays Flat with true_black_oled and rejects slider mutation.
        let mut tv = MobileMorphState::new(SurfaceKind::TvKiosk);
        assert_eq!(tv.active_intent().profile, FidelityProfile::Flat);
        assert!(tv.host_snapshot.true_black_oled);
        assert!(matches!(
            tv.set_morph_slider(false, 100, Some(FidelityProfile::Optical), 100),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
    }
}

#[cfg(test)]
mod sse_and_escape_tests {
    use super::*;

    #[test]
    fn strip_osc52_strips_c1_osc8_csi_bidi_and_redacts_secrets() {
        let matcher = LinearSecretMatcher::new();
        let raw = concat!(
            "pre",
            "\u{009D}52;c;ZXZpbA==\u{009C}",
            "\x1b]8;;https://evil.test\x07link\x1b]8;;\x07",
            "\x1b[31mred\x1b[0m",
            "\u{202E}bidi",
            " tok=ghp_1234567890abcdef1234"
        );
        let clean = strip_osc52_and_sanitize(raw, &matcher, MAX_TERMINAL_GRID_ROW_BYTES);
        assert!(clean.starts_with("prelinkredbidi tok="));
        assert!(!clean.contains("ZXZpbA=="));
        assert!(!clean.contains("evil.test"));
        assert!(!clean.contains("[31m"));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains("ghp_1234567890abcdef1234"));
    }

    #[test]
    fn sse_v2_parser_handles_split_utf8_caps_data_and_clears_stale_id() {
        let mut parser = SseV2ChunkParser::default();
        let full = "id: 4\nevent: chat.node\ndata: hi 🚀\n\n".as_bytes();
        let split = full.iter().position(|&b| b == 0xF0).unwrap_or(0) + 2;
        let first = parser.ingest(&full[..split]);
        assert_eq!(first.ok(), Some(Vec::new()));
        let second = parser
            .ingest(&full[split..])
            .unwrap_or_else(|e| panic!("split utf8 failed: {e}"));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].id, Some(4));
        assert_eq!(second[0].data, "hi 🚀");
        assert_eq!(parser.last_seq(), 4);

        // Stale id-only block must not bleed into next frame.
        let stale = parser
            .ingest(b"id: 99\n\nevent: chat.node\ndata: ok\n\n")
            .unwrap_or_else(|e| panic!("stale id failed: {e}"));
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].id, None);
        assert_eq!(stale[0].data, "ok");
        assert_eq!(parser.last_seq(), 4);

        // Multi-line data exceeding MAX_SSE_LINE_BYTES fails and resets cleanly.
        let line_payload = "a".repeat(MAX_SSE_LINE_BYTES - 10);
        let overflow = format!("event: chat.node\ndata: {line_payload}\ndata: {line_payload}\n\n");
        assert!(parser.ingest(overflow.as_bytes()).is_err());

        // Invalid event names with control chars fail and reset cleanly.
        assert!(parser.ingest(b"event: bad\x07name\ndata: x\n\n").is_err());

        // Parser remains usable after error resets.
        let recovered = parser
            .ingest(b"id: 5\nevent: chat.node\ndata: recovered\n\n")
            .unwrap_or_else(|e| panic!("recovery failed: {e}"));
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, Some(5));
        assert_eq!(recovered[0].data, "recovered");
    }

    #[test]
    fn mobile_ptc_approval_card_validates_and_blocks_tv_kiosk() {
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x77; 16],
                approval_nonce: [0x88; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("deploy".to_owned()),
                resource_path: "https://example.test/release".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Confirm deploy".to_owned(),
                expires_ns: 123_456,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 12,
                script_sha256: srx_proto::ContentDigest([0x33; 32]),
                vm_ops_used: 50,
                host_calls_used: 1,
                peak_heap_bytes: 2_048,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: Vec::new(),
                rolled_back_paths: Vec::new(),
                rollback_handle: None,
            },
        };

        let mobile = MobilePtcTraceState::from_run_rep(&rep, false);
        let card = match mobile.to_mobile_approval_card(false) {
            Ok(Some(c)) => c,
            other => panic!("expected validated approval card, got {other:?}"),
        };
        assert_eq!(card.request_id, [0x77; 16]);
        assert!(!card.reversible);
        assert!(card.risk_badge.contains("NON-REVERSIBLE"));
        assert!(crate::ApprovalVerifier::validate_card(&card).is_ok());
        assert!(matches!(
            mobile.to_mobile_approval_card(true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));

        let tv = MobilePtcTraceState::from_run_rep(&rep, true);
        assert_eq!(tv.status_pill().badge_text, "PTC PAUSED · Read-only TV");
        assert!(tv.status_pill().read_only_surface);
        assert!(matches!(
            tv.to_mobile_approval_card(true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
    }

    #[test]
    fn mobile_ptc_action_builders_enforce_tv_readonly() {
        let sid = srx_proto::SessionId([0xaa; 16]);
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x77; 16],
                approval_nonce: [0x88; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("deploy".to_owned()),
                resource_path: "https://example.test/release".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Confirm deploy".to_owned(),
                expires_ns: 123_456,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 12,
                script_sha256: srx_proto::ContentDigest([0x33; 32]),
                vm_ops_used: 50,
                host_calls_used: 1,
                peak_heap_bytes: 2_048,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: vec![srx_proto::PtcCallSummary {
                    index: 0,
                    tool_name: "read_file".to_owned(),
                    ok: true,
                    byte_len: 100,
                    trust_rank: srx_proto::TrustRank::ToolOutput,
                }],
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 12,
                    session_id: sid,
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/lib.rs".to_owned(),
                        pre_digest: None,
                        post_digest: None,
                    }],
                }),
            },
        };

        let mut mobile = MobilePtcTraceState::from_run_rep(&rep, false);
        mobile.view.attach_spilled_slot(0, 9);
        assert!(matches!(
            mobile.build_resume_request(sid, true, false),
            Ok(Some(req)) if req.approved && req.session_id == sid
        ));
        assert!(matches!(
            mobile.build_rollback_request(false),
            Ok(Some(req)) if req.handle.exec_id == 12
        ));
        assert!(matches!(
            mobile.build_read_span_request(sid, 0, false),
            Ok(Some(req)) if req.slot_id == 9
        ));
        assert!(matches!(
            mobile.build_resume_request(sid, true, true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            mobile.build_rollback_request(true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            mobile.build_read_span_request(sid, 0, true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));

        let tv = MobilePtcTraceState::from_run_rep(&rep, true);
        assert!(matches!(
            tv.build_resume_request(sid, false, false),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            tv.build_rollback_request(false),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            tv.build_read_span_request(sid, 0, false),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
    }

    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI (OPENSSL_cpuid_setup) is unsupported by Miri"
    )]
    #[test]
    fn encrypted_draft_roundtrip_preserves_outliner_metadata_and_validates_fields() {
        let mut q = OfflineDraftQueue::new();
        let key_mat = [0x42u8; 32];
        let vault_id = [0x77u8; 32];

        assert!(
            q.enqueue_outliner(
                IdempotencyKey([1; 16]),
                "bad vault",
                false,
                Some([0u8; 32]),
                Some("journals/2026_12_28.md".to_owned()),
                Some("2026-12-28".to_owned()),
            )
            .is_err()
        );
        assert!(
            q.enqueue_outliner(
                IdempotencyKey([2; 16]),
                "bad path",
                false,
                Some(vault_id),
                Some("../escape.md".to_owned()),
                Some("2026-12-28".to_owned()),
            )
            .is_err()
        );
        assert!(
            q.enqueue_outliner(
                IdempotencyKey([3; 16]),
                "bad date",
                false,
                Some(vault_id),
                Some("journals/2026_12_28.md".to_owned()),
                Some("2026-13-01".to_owned()),
            )
            .is_err()
        );

        let count = q
            .enqueue_outliner(
                IdempotencyKey([9; 16]),
                "- Captured note [[arch]]",
                false,
                Some(vault_id),
                Some("journals/2026_12_28.md".to_owned()),
                Some("2026-12-28".to_owned()),
            )
            .unwrap_or(0);
        assert_eq!(count, 1);

        let sealed = q.seal_encrypted_drafts(&key_mat).unwrap_or_default();
        assert!(!sealed.is_empty());

        let mut restored = OfflineDraftQueue::new();
        let opened = restored
            .open_encrypted_drafts(&sealed, &key_mat)
            .unwrap_or(0);
        assert_eq!(opened, 1);
        let replayed = restored.replay_once();
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].target_vault_id, Some(vault_id));
        assert_eq!(
            replayed[0].target_rel_path.as_deref(),
            Some("journals/2026_12_28.md")
        );
        assert_eq!(replayed[0].capture_utc_date.as_deref(), Some("2026-12-28"));

        // Re-check atomic validation rejects tampered metadata inside sealed blob.
        let mut tampered = OfflineDraftQueue::new();
        assert!(
            tampered
                .enqueue(IdempotencyKey([10; 16]), "tampered", false)
                .is_ok()
        );
        if let Some(d) = tampered.queue.back_mut() {
            d.capture_utc_date = Some("invalid".to_owned());
        }
        let bad_blob = tampered.seal_encrypted_drafts(&key_mat).unwrap_or_default();
        let mut target = OfflineDraftQueue::new();
        assert!(target.open_encrypted_drafts(&bad_blob, &key_mat).is_err());
        assert_eq!(target.len(), 0);
    }

    #[test]
    fn predictive_terminal_state_apply_session_read_v2_zeroizes_on_reset() {
        let mut st = PredictiveTerminalState::default();
        st.push_speculative("echo");
        let r1 = srx_proto::SessionReadV2Resp {
            session_id: "s1".into(),
            generation: 1,
            next_seq: 4,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "ec".into(),
            alive: true,
            exit_code: None,
        };
        assert_eq!(st.apply_session_read_v2(&r1), srx_kit::CursorUpdate::Append);
        assert_eq!(st.confirmed, "ec");
        assert_eq!(st.speculative, "ho");

        let r_reset = srx_proto::SessionReadV2Resp {
            session_id: "s1".into(),
            generation: 2,
            next_seq: 3,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "fresh".into(),
            alive: true,
            exit_code: None,
        };
        assert_eq!(
            st.apply_session_read_v2(&r_reset),
            srx_kit::CursorUpdate::Reset(srx_kit::CursorResetReason::GenerationChanged)
        );
        assert_eq!(st.confirmed, "fresh");
        assert!(st.speculative.is_empty());

        let r_huge = srx_proto::SessionReadV2Resp {
            session_id: "s1".into(),
            generation: 2,
            next_seq: 100,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "x".repeat(MAX_PREDICTIVE_CONFIRMED_BYTES + 1024),
            alive: true,
            exit_code: None,
        };
        assert_eq!(
            st.apply_session_read_v2(&r_huge),
            srx_kit::CursorUpdate::Append
        );
        assert_eq!(st.confirmed.len(), MAX_PREDICTIVE_CONFIRMED_BYTES);
    }

    #[test]
    fn mobile_browser_media_design_and_settings_parity_guards() {
        let legacy_json = r#"{
            "active_model": "local-default",
            "thinking_level": "high",
            "preset": "request_review",
            "sandbox_enabled": true,
            "non_workspace_file_access": "ask",
            "internet_access": "ask",
            "notifications_enabled": true,
            "keep_awake": false,
            "browser_allowlist": []
        }"#;
        let parsed: AntigravityMobileSettings =
            serde_json::from_str(legacy_json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.work_mode, "software_engineering");
        assert!(!parsed.browser_tab_muted);

        assert!(MobileBrowserGuard::build_resize_req("default", 1280, 720, true).is_err());
        assert!(MobileBrowserGuard::build_resize_req("../bad", 1280, 720, false).is_err());
        assert!(MobileBrowserGuard::build_resize_req("default", 0, 720, false).is_err());
        assert!(MobileBrowserGuard::build_resize_req("default", 4097, 720, false).is_err());
        assert!(MobileBrowserGuard::build_resize_req("default", 4096, 4096, false).is_ok());
        assert!(MobileBrowserGuard::build_resize_req("default", 1280, 720, false).is_ok());

        assert!(MobileBrowserGuard::build_history_req("default", "back", true).is_err());
        assert!(MobileBrowserGuard::build_history_req("default", "list", true).is_ok());
        assert!(MobileBrowserGuard::build_history_req("default", "list", false).is_ok());
        assert!(MobileBrowserGuard::build_history_req("default", "jump", false).is_err());
        assert!(MobileBrowserGuard::build_history_req("default", "reload", false).is_ok());

        assert!(MobileBrowserGuard::build_close_req("default", true).is_err());
        assert!(MobileBrowserGuard::build_close_req("work-1", false).is_ok());

        let input =
            MobileBrowserGuard::build_input_req("main", 3, "Pinch", r#"{"scale":1.5}"#, false)
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(input.profile, "main");
        assert_eq!(input.frame_epoch, 3);
        assert_eq!(input.kind, "pinch");
        assert!(MobileBrowserGuard::build_input_req("main", 3, "pinch", "{}", true).is_err());
        assert!(MobileBrowserGuard::build_input_req("main", 3, "teleport", "{}", false).is_err());
        assert!(MobileBrowserGuard::build_input_req("main", 3, "key", "a\nb", false).is_err());
        let oversized = "x".repeat(4097);
        assert!(MobileBrowserGuard::build_input_req("main", 3, "type", &oversized, false).is_err());

        assert!(MobileBrowserGuard::build_media_preview_req("../secret.pdf", 512, 512, 0).is_err());
        assert!(MobileBrowserGuard::build_media_preview_req("docs/spec.pdf", 0, 512, 0).is_err());
        assert!(
            MobileBrowserGuard::build_media_preview_req("docs/spec.pdf", 512, 512, 4097).is_err()
        );
        let media = MobileBrowserGuard::build_media_preview_req("docs/spec.pdf", 512, 512, 2)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(media.page_index, 2);

        assert!(MobileDesignOverlayState::build_toggle_req("A", true).is_err());
        assert!(MobileDesignOverlayState::build_toggle_req("X", false).is_err());
        assert!(
            MobileDesignOverlayState::build_toggle_req("reset", false)
                .unwrap_or_else(|e| panic!("{e}"))
                .reset
        );
        assert!(MobileDesignOverlayState::build_sourcemap_req("../app.map", 1, 2, false).is_err());
        assert!(MobileDesignOverlayState::build_sourcemap_req("dist/app.map", 1, 2, true).is_err());
        assert!(MobileDesignOverlayState::build_sourcemap_req("dist/app.map", 1, 2, false).is_ok());

        let state = MobileDesignOverlayState::from_resp(&srx_proto::DesignOverlayStateResp {
            alignment: true,
            grid: true,
            dimensions: false,
            grid_columns: 12,
            grid_gutter_px: 16,
            grid_margin_px: 24,
            grid_baseline_px: 8,
            active_shortcuts: vec!["A".to_owned(), "G".to_owned()],
        });
        assert_eq!(state.summary_badge(), "Design: A/G (12 col)");
        assert_eq!(
            MobileDesignOverlayState::default().summary_badge(),
            "Design: off (12 col)"
        );
    }

    #[test]
    fn companion_states_project_prangri_widget_snapshots_across_forms() {
        let mut appearance = MobileAppearanceState::new(SurfaceKind::Mobile);
        let _ = appearance.apply("catppuccin-mocha", true, 1, None);
        let phone_picker = appearance.theme_picker_widget(crate::widgets::MobileSurfaceForm::Phone);
        let tv_picker = appearance.theme_picker_widget(crate::widgets::MobileSurfaceForm::Tv10ft);
        assert_eq!(phone_picker.selected_slug, "catppuccin-mocha");
        assert!(phone_picker.cvd_safe);
        assert_eq!(phone_picker.min_target_pt, 44);
        assert!(!phone_picker.read_only);
        assert_eq!(tv_picker.min_target_pt, 64);
        assert!(tv_picker.read_only);

        let mut gate = MobileEvalGateState::new("g1", "deadbeef", 128);
        assert_eq!(gate.progress_widget().value_bps, 0);
        gate.record_case("c1", "s1", true, "ok");
        gate.record_case("c2", "s1", false, "bad");
        let prog = gate.progress_widget();
        assert_eq!(prog.value_bps, 5_000);
        assert_eq!(prog.max_bps, srx_kit::MAX_PROGRESS_BPS);

        let mut posture = MobilePostureState::default();
        posture.apply_airgap(AirgapSurfaceView {
            egress_tier: EgressTier::LanVpnMesh,
            ..Default::default()
        });
        posture.apply_mesh(MeshBannerState {
            enabled: true,
            paused_until_ns: Some(42),
            hold_reason: None,
            peers: Vec::new(),
        });
        let unsealed = posture.status_toast_widget(false);
        let sealed = posture.status_toast_widget(true);
        assert_eq!(unsealed.toasts.len(), 1);
        assert!(sealed.toasts.is_empty());
        assert_eq!(sealed.segments.len(), 2);

        let checklist = MobilePlanChecklistState::new(
            vec![
                MobilePlanStep {
                    id: "step-1".to_owned(),
                    op_tag: "edit".to_owned(),
                    summary: "wire widget".to_owned(),
                    selected: true,
                },
                MobilePlanStep {
                    id: "step-2".to_owned(),
                    op_tag: "test".to_owned(),
                    summary: "run suite".to_owned(),
                    selected: false,
                },
            ],
            false,
        );
        let tablet_list = checklist.action_list_widget(crate::widgets::MobileSurfaceForm::Tablet);
        assert_eq!(tablet_list.items.len(), 2);
        assert!(tablet_list.items[0].selected);
        assert!(!tablet_list.items[1].selected);
        assert_eq!(tablet_list.min_target_pt, 44);
        assert!(!tablet_list.read_only);
    }

    #[test]
    fn companion_catalog_threads_diff_and_settings_project_widget_snapshots() {
        let mut catalog = MobileMarketplaceCatalog::default();
        catalog.rows.push(crate::types::MobileMarketplaceRow {
            coordinate: "hub/lint@1.0.0".to_owned(),
            id: "lint".to_owned(),
            class: "plugin".to_owned(),
            version: "1.0.0".to_owned(),
            summary: "Linter".to_owned(),
            license_spdx: "MIT".to_owned(),
            trust_tier: "signed".to_owned(),
            status: "active".to_owned(),
            byte_size: 42,
            sha256: "abc".to_owned(),
            install_command: None,
        });
        let market_tbl = catalog.data_table_widget(10, crate::widgets::MobileSurfaceForm::Tv10ft);
        assert_eq!(market_tbl.headers.len(), 5);
        assert_eq!(market_tbl.rows.len(), 1);
        assert!(market_tbl.read_only);

        let mut hub = MobileThreadHubState::default();
        hub.threads.push(MobileThreadSummary {
            id: "t1".to_owned(),
            title: "Fix widgets".to_owned(),
            provider: "claude".to_owned(),
            model: "sonnet".to_owned(),
            env_mode: "worktree".to_owned(),
            turn_count: 3,
            queued_count: 1,
        });
        let thread_tbl = hub.data_table_widget(10, crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(thread_tbl.rows.len(), 1);
        assert!(!thread_tbl.read_only);

        let diff = MobileDiffTriageState {
            sections: vec![
                MobileDiffSection {
                    path: "src/main.rs".to_owned(),
                    risk_label: "HIGH".to_owned(),
                    folded: false,
                    lines: vec!["+let x = 1;".to_owned()],
                },
                MobileDiffSection {
                    path: "Cargo.lock".to_owned(),
                    risk_label: "LOW".to_owned(),
                    folded: true,
                    lines: vec!["+version = 2".to_owned()],
                },
            ],
            truncated: false,
        };
        let acc = diff.accordion_widget(crate::widgets::MobileSurfaceForm::Tablet);
        assert_eq!(acc.sections.len(), 2);
        assert!(acc.sections[0].expanded);
        assert!(!acc.sections[0].body.is_empty());
        assert!(!acc.sections[1].expanded);
        assert!(acc.sections[1].body.is_empty());

        let settings = MobileSettingsProfile::default();
        let phone_toggles = settings.toggle_widgets(crate::widgets::MobileSurfaceForm::Phone);
        let tv_toggles = settings.toggle_widgets(crate::widgets::MobileSurfaceForm::Tv10ft);
        assert_eq!(phone_toggles.len(), 4);
        assert_eq!(phone_toggles[0].min_target_pt, 44);
        assert_eq!(tv_toggles[0].min_target_pt, 64);
        assert!(tv_toggles[0].read_only);

        for res in [
            serde_json::to_string(&market_tbl),
            serde_json::to_string(&thread_tbl),
            serde_json::to_string(&acc),
            serde_json::to_string(&phone_toggles),
        ] {
            match res {
                Ok(json) => assert!(!json.is_empty()),
                Err(e) => panic!("serialization failed: {e}"),
            }
        }
    }

    #[test]
    fn companion_select_dialog_text_and_overflow_complete_widget_coverage() {
        let settings = MobileSettingsProfile::default();
        let selects = settings.select_widgets(crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(selects.len(), 3);
        assert_eq!(selects[0].display_label, "anthropic");
        assert_eq!(selects[1].display_label, "Build");
        assert_eq!(selects[2].display_label, "medium");
        assert_eq!(selects[0].min_target_pt, 44);

        let draft = OfflineDraft {
            idempotency_key: IdempotencyKey([1u8; 16]),
            body: "Ship widget parity".to_owned(),
            requires_approval: false,
            target_vault_id: None,
            target_rel_path: None,
            capture_utc_date: None,
        };
        let field = draft.text_field_widget(crate::widgets::MobileSurfaceForm::Tablet);
        assert_eq!(field.id, "offline-draft");
        assert_eq!(field.text, "Ship widget parity");
        assert!(field.error.is_none());

        let ask = MobileAskQuestionCard {
            question: "Proceed with release?".to_owned(),
            options: vec!["Yes".to_owned(), "No".to_owned()],
            multi_select: false,
        };
        let phone_sheet =
            ask.dialog_sheet_widget(390, false, crate::widgets::MobileSurfaceForm::Phone);
        assert!(phone_sheet.visible);
        assert!(phone_sheet.bottom_sheet);
        assert_eq!(phone_sheet.actions.len(), 2);
        let sealed_sheet =
            ask.dialog_sheet_widget(390, true, crate::widgets::MobileSurfaceForm::Phone);
        assert!(!sealed_sheet.visible);
        assert!(sealed_sheet.actions.is_empty());

        let usage = MobileAmbientUsageState::from_usage(1200, 300, 50_000, 200_000, "closed");
        let narrow = usage.overflow_bar_widget(240);
        assert_eq!(narrow.visible_ids, vec!["usage-badge", "usage-tokens"]);
        assert_eq!(narrow.overflow_ids, vec!["usage-breaker"]);

        for res in [
            serde_json::to_string(&selects),
            serde_json::to_string(&field),
            serde_json::to_string(&phone_sheet),
            serde_json::to_string(&narrow),
        ] {
            match res {
                Ok(json) => assert!(!json.is_empty()),
                Err(e) => panic!("serialization failed: {e}"),
            }
        }
    }

    #[test]
    fn mobile_dtn_spool_queue_rejects_non_positive_clock_in_evict_and_pop()
    -> Result<(), MobileError> {
        let mut q = MobileDtnSpoolQueue::default();
        let now = 1_000i64;
        q.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [0x11u8; 16],
                payload: vec![0xAAu8; 5_000],
                expires_ns: now + 100,
            },
            EgressTier::LanVpnMesh,
            now,
        )?;
        q.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [0x22u8; 16],
                payload: vec![0xBBu8; 256],
                expires_ns: now + 500,
            },
            EgressTier::LanVpnMesh,
            now,
        )?;

        assert_eq!(q.evict_expired(0), 0);
        assert_eq!(q.evict_expired(-1), 0);
        assert_eq!(q.pop_next_prioritized(0), None);
        assert_eq!(q.pop_next_prioritized(-1), None);
        assert_eq!(q.control_and_bulk_counts(), (1, 1));

        let popped = q
            .pop_next_prioritized(now + 10)
            .unwrap_or_else(|| panic!("expected control item"));
        assert_eq!(popped.envelope_id, [0x22u8; 16]);
        assert_eq!(q.evict_expired(now + 100), 1);
        assert_eq!(q.control_and_bulk_counts(), (0, 0));
        Ok(())
    }

    #[test]
    fn mobile_dtn_spool_rejects_ttl_above_seven_days() -> Result<(), MobileError> {
        let mut q = MobileDtnSpoolQueue::default();
        let now = 1_000i64;
        assert!(matches!(
            q.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: [0x31u8; 16],
                    payload: vec![0xCCu8; 64],
                    expires_ns: now + MOBILE_DTN_MAX_TTL_NS + 1,
                },
                EgressTier::LanVpnMesh,
                now,
            ),
            Err(MobileError::Codec(_))
        ));
        q.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [0x32u8; 16],
                payload: vec![0xCCu8; 64],
                expires_ns: now + MOBILE_DTN_MAX_TTL_NS,
            },
            EgressTier::LanVpnMesh,
            now,
        )?;
        assert_eq!(q.control_and_bulk_counts(), (1, 0));
        Ok(())
    }

    #[test]
    fn mobile_dtn_spool_queue_rejects_zero_id_empty_payload_and_drops_cleanly()
    -> Result<(), MobileError> {
        let mut q = MobileDtnSpoolQueue::default();
        let now = 1_000i64;
        assert!(matches!(
            q.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: [0u8; 16],
                    payload: vec![0xAAu8; 16],
                    expires_ns: now + 60,
                },
                EgressTier::LanVpnMesh,
                now,
            ),
            Err(MobileError::Codec(_))
        ));
        assert!(matches!(
            q.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: [0x41u8; 16],
                    payload: Vec::new(),
                    expires_ns: now + 60,
                },
                EgressTier::LanVpnMesh,
                now,
            ),
            Err(MobileError::Codec(_))
        ));
        q.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [0x42u8; 16],
                payload: vec![0x5Au8; 32],
                expires_ns: now + 60,
            },
            EgressTier::LanVpnMesh,
            now,
        )?;
        assert_eq!(q.control_and_bulk_counts(), (1, 0));
        drop(q);
        Ok(())
    }

    #[test]
    fn companion_projects_m3b_batch3_widget_snapshots() {
        let settings = MobileSettingsProfile::default();
        let stepper = settings.compaction_stepper_widget(crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(stepper.value, 20);
        assert_eq!(stepper.min_target_pt, 44);

        let mut hub = MobileThreadHubState::default();
        hub.set_provider_filter("claude");
        let chips = hub.provider_chips_widget(crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(chips.chips.len(), 4);
        assert!(
            chips
                .chips
                .iter()
                .any(|c| c.label == "claude" && c.selected)
        );

        let open_menu = hub.context_menu_widget(false, crate::widgets::MobileSurfaceForm::Phone);
        let sealed_menu = hub.context_menu_widget(true, crate::widgets::MobileSurfaceForm::Phone);
        let tv_menu = hub.context_menu_widget(false, crate::widgets::MobileSurfaceForm::Tv10ft);
        assert!(open_menu.visible);
        assert!(!sealed_menu.visible);
        assert!(!tv_menu.visible);

        let diff = MobileDiffTriageState {
            sections: vec![MobileDiffSection {
                path: "src/auth.rs".to_owned(),
                risk_label: "HIGH".to_owned(),
                folded: false,
                lines: vec!["+ok".to_owned()],
            }],
            truncated: false,
        };
        let log_view = diff.log_stream_widget(10, crate::widgets::MobileSurfaceForm::Tablet);
        assert_eq!(log_view.entries.len(), 1);
        assert_eq!(log_view.entries[0].marker, "[WRN]");

        let plan = MobilePlanChecklistState::new(Vec::new(), false);
        assert!(
            plan.shortcut_help_widget(false, crate::widgets::MobileSurfaceForm::Phone)
                .visible
        );
        assert!(
            !plan
                .shortcut_help_widget(true, crate::widgets::MobileSurfaceForm::Phone)
                .visible
        );
    }

    #[test]
    fn adr0034_mobile_workspace_path_rejects_fillers_and_tag_chars() {
        for bad in [
            "src/\u{3164}lib.rs",
            "src/\u{FFA0}lib.rs",
            "src/\u{E0001}lib.rs",
        ] {
            assert!(
                MobileBrowserGuard::validate_rel_path(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
        assert!(MobileBrowserGuard::validate_rel_path("src/lib.rs").is_ok());
    }

    #[test]
    fn companion_projects_m3b_batch4_widget_snapshots() {
        let settings = MobileSettingsProfile::default();
        let slider = settings.compaction_slider_widget(crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(slider.low, 20);
        assert_eq!(slider.min_target_pt, 44);

        let radio = settings.diff_style_radio_widget(crate::widgets::MobileSurfaceForm::Phone);
        assert!(radio.horizontal);
        assert!(radio.options[0].selected);

        let catalog = MobileMarketplaceCatalog::default();
        let pager = catalog.pagination_widget(1, 3, 24, crate::widgets::MobileSurfaceForm::Tablet);
        assert_eq!(pager.total_pages, 3);

        let ide = MobileIdeSummary::default();
        let inspector = ide.property_inspector_widget(8, crate::widgets::MobileSurfaceForm::Tv10ft);
        assert_eq!(inspector.rows.len(), 5);
        assert!(inspector.rows[0].read_only);

        let posture = MobilePostureState::default();
        let alert = posture.alert_banner_widget(crate::widgets::MobileSurfaceForm::Phone);
        assert!(alert.visible);
        assert_eq!(alert.severity, "warn");
    }

    #[test]
    fn companion_projects_m3b_batch5_widget_snapshots() {
        let draft = OfflineDraft {
            idempotency_key: IdempotencyKey([1u8; 16]),
            body: "first\nsecond".to_owned(),
            requires_approval: false,
            target_vault_id: None,
            target_rel_path: None,
            capture_utc_date: None,
        };
        let area = draft.text_area_widget(8, crate::widgets::MobileSurfaceForm::Phone);
        assert_eq!(area.line_count, 2);
        assert_eq!(area.min_target_pt, 44);

        let settings = MobileSettingsProfile::default();
        let open_combo =
            settings.model_combobox_widget(6, false, crate::widgets::MobileSurfaceForm::Phone);
        let sealed_combo =
            settings.model_combobox_widget(6, true, crate::widgets::MobileSurfaceForm::Phone);
        assert!(open_combo.open);
        assert!(!open_combo.options.is_empty());
        assert!(!sealed_combo.open);
        assert!(sealed_combo.options.is_empty());

        let mut hub = MobileThreadHubState::default();
        let seg_wt = hub.env_mode_segmented_widget(crate::widgets::MobileSurfaceForm::Phone);
        assert!(seg_wt.items[0].selected);
        let _ = hub.toggle_env_mode();
        let seg_local = hub.env_mode_segmented_widget(crate::widgets::MobileSurfaceForm::Phone);
        assert!(seg_local.items[1].selected);

        let posture = MobilePostureState::default();
        assert!(
            posture
                .tooltip_popover_widget(false, crate::widgets::MobileSurfaceForm::Phone)
                .visible
        );
        assert!(
            !posture
                .tooltip_popover_widget(true, crate::widgets::MobileSurfaceForm::Phone)
                .visible
        );

        let usage = MobileAmbientUsageState::from_usage(120, 80, 50_000, 100_000, "closed");
        let kpi = usage.kpi_stat_card_widget(crate::widgets::MobileSurfaceForm::Tv10ft);
        assert!(kpi.read_only);
        assert_eq!(kpi.samples, vec![5_000]);
    }

    #[test]
    fn protocol_surface_sanitizes_clamps_trust_and_caps_size() -> Result<(), MobileError> {
        let mut poisoned = srx_proto::ProtocolSurfaceState::default();
        poisoned.a2a_tasks.push(srx_proto::A2aTaskSummary {
            id: "t-\u{202e}1".to_owned(),
            context_id: "c1".to_owned(),
            status: srx_proto::A2aTaskStatus::Working,
            trust_rank: srx_proto::TrustRank::OperatorSigned,
            summary: "ok\x1b[31mmsg".to_owned(),
        });
        poisoned.lsp_diags.push(srx_proto::LspDiagSummary {
            uri: "file:///m.rs".to_owned(),
            line: 1,
            character: 0,
            severity: 99,
            code: Some("E\n1".to_owned()),
            message: "diag\u{200b}".to_owned(),
        });
        let resp = srx_proto::ProtocolSurfaceSnapshotResp { state: poisoned };
        let raw = serde_json::to_vec(&resp).map_err(|e| MobileError::Codec(e.to_string()))?;
        let mobile = MobileProtocolSurfaceState::from_snapshot_json(&raw)?;
        assert!(mobile.has_entries());
        assert_eq!(mobile.summary_line(), "Protocols: a2a=1 ag_ui=0 lsp=1");
        assert_eq!(mobile.state.a2a_tasks[0].id, "t-1");
        assert_eq!(
            mobile.state.a2a_tasks[0].trust_rank,
            srx_proto::TrustRank::UntrustedExternal
        );
        assert_eq!(mobile.state.lsp_diags[0].severity, 4);
        assert_eq!(mobile.state.lsp_diags[0].code.as_deref(), Some("E1"));

        let oversized = vec![b' '; MAX_MOBILE_PROTOCOL_SURFACE_BYTES + 1];
        assert!(MobileProtocolSurfaceState::from_snapshot_json(&oversized).is_err());
        Ok(())
    }

    #[test]
    fn companion_projects_m3b_batch6_widget_snapshots() {
        let phone = crate::widgets::MobileSurfaceForm::Phone;
        let tv = crate::widgets::MobileSurfaceForm::Tv10ft;

        let diff = MobileDiffTriageState::default();
        let divider = diff.split_divider_widget(6_000, phone);
        assert_eq!(divider.ratio_bp, 6_000);
        assert_eq!(divider.min_target_pt, 44);

        let catalog = MobileMarketplaceCatalog::default();
        let search = catalog.search_filter_bar_widget("rust", 3, phone);
        assert!(search.visible);
        assert_eq!(search.match_index, 1);
        assert_eq!(search.match_count, 3);

        let empty_phone = catalog.empty_state_card_widget(phone);
        let empty_tv = catalog.empty_state_card_widget(tv);
        assert!(empty_phone.can_activate);
        assert!(!empty_tv.can_activate);
        assert!(empty_tv.action_disabled);

        let ide = MobileIdeSummary::default();
        let panel = ide.tab_panel_container_widget(1, 2, phone);
        assert_eq!(panel.active_index, 1);
        assert_eq!(panel.pages.len(), 3);

        let plan = MobilePlanChecklistState::new(
            vec![
                MobilePlanStep {
                    id: "s1".to_owned(),
                    op_tag: "Plan".to_owned(),
                    summary: "Draft".to_owned(),
                    selected: true,
                },
                MobilePlanStep {
                    id: "s2".to_owned(),
                    op_tag: "Apply".to_owned(),
                    summary: "Commit".to_owned(),
                    selected: false,
                },
            ],
            false,
        );
        let wiz = plan.stepper_wizard_widget(phone);
        assert_eq!(wiz.steps.len(), 2);
        assert_eq!(wiz.steps[0].marker, "[v]");
    }

    #[test]
    fn companion_projects_m3b_batch7_widget_snapshots() {
        let phone = crate::widgets::MobileSurfaceForm::Phone;
        let tv = crate::widgets::MobileSurfaceForm::Tv10ft;

        let appearance = MobileAppearanceState::default();
        let swatches = appearance.color_swatch_picker_widget(phone);
        assert_eq!(swatches.swatches.len(), 4);
        assert_eq!(swatches.min_target_pt, 44);

        let schedule = MobileScheduleCard {
            automation_id: "daily-audit".to_owned(),
            cron_expr: "0 9 * * *".to_owned(),
            prompt_text: "audit".to_owned(),
            enabled: true,
        };
        let cal = schedule.calendar_grid_widget(srx_kit::CalendarDate::new(2026, 12, 29), phone);
        assert_eq!(cal.selected_iso, "2026-12-29");
        assert!(!cal.disabled);

        let overlay = MobileDesignOverlayState::default();
        assert!(overlay.drawer_sheet_widget(4, false, phone).visible);
        assert!(!overlay.drawer_sheet_widget(4, true, phone).visible);

        let plan = MobilePlanChecklistState::new(
            vec![MobilePlanStep {
                id: "s1".to_owned(),
                op_tag: "Plan".to_owned(),
                summary: "Draft".to_owned(),
                selected: false,
            }],
            false,
        );
        let board = plan.kanban_board_widget(4, phone);
        assert_eq!(board.columns[0].cards.len(), 1);

        let mut term = PredictiveTerminalState::default();
        term.confirmed = "ready".to_owned();
        term.speculative = "ls".to_owned();
        let term_view = term.terminal_pane_widget(4, tv);
        assert!(term_view.read_only);
        assert_eq!(term_view.lines.len(), 2);
    }

    #[test]
    fn companion_projects_m3b_batch8_widget_snapshots() {
        let phone = crate::widgets::MobileSurfaceForm::Phone;
        let tv = crate::widgets::MobileSurfaceForm::Tv10ft;

        let settings = MobileSettingsProfile::default();
        let hotkey = settings.palette_hotkey_widget(phone);
        assert_eq!(hotkey.display_chord, "Ctrl+P");
        assert_eq!(hotkey.min_target_pt, 44);

        let mut gate = MobileEvalGateState::new("g-1", "deadbeef", 10);
        gate.record_case("c1", "Output", true, "ok");
        let rating = gate.rating_control_widget(phone);
        assert_eq!(rating.value, 5);
        assert!(rating.read_only);

        let schedule = MobileScheduleCard {
            automation_id: "daily-audit".to_owned(),
            cron_expr: "0 9 * * *".to_owned(),
            prompt_text: "audit".to_owned(),
            enabled: true,
        };
        let time = schedule.time_input_widget(srx_kit::TimeValue::new(9, 0, 0), phone);
        assert_eq!(time.display, "09:00:00");

        let usage = MobileAmbientUsageState::from_usage(100, 50, 10_000, 100_000, "closed");
        let chart = usage.metric_bar_chart_widget(tv);
        assert_eq!(chart.bars.len(), 2);
        assert!(chart.read_only);

        let mut hub = MobileThreadHubState::default();
        hub.set_pending_device_approvals(2);
        let inbox = hub.notification_center_widget(4, phone);
        assert_eq!(inbox.unread_count, 1);
    }

    #[test]
    fn companion_projects_m3b_batch9_widget_snapshots() {
        let phone = crate::widgets::MobileSurfaceForm::Phone;
        let tv = crate::widgets::MobileSurfaceForm::Tv10ft;

        let posture = MobilePostureState::default();
        let avatar = posture.avatar_badge_widget("Sharbh Operator", phone);
        assert_eq!(avatar.initials, "SO");
        assert_eq!(avatar.min_target_pt, 44);
        let pin = posture.pairing_pin_widget(6, tv);
        assert!(pin.masked);
        assert!(pin.disabled);
        assert_eq!(pin.min_target_pt, 64);

        let catalog = MobileMarketplaceCatalog::default();
        assert_eq!(
            catalog
                .loading_skeleton_widget(true, phone)
                .row_widths_bps
                .len(),
            3
        );
        assert!(
            catalog
                .loading_skeleton_widget(false, phone)
                .row_widths_bps
                .is_empty()
        );

        let draft = OfflineDraft {
            idempotency_key: IdempotencyKey([1u8; 16]),
            body: "note body".to_owned(),
            requires_approval: false,
            target_vault_id: None,
            target_rel_path: Some("docs/note.md".to_owned()),
            capture_utc_date: None,
        };
        let drop_view = draft.file_drop_zone_widget(phone);
        assert_eq!(drop_view.files.len(), 1);
        assert_eq!(drop_view.files[0].name, "note.md");

        let learn = MobileLearnDraftCard {
            kind: "rule".to_owned(),
            slug: "batch9".to_owned(),
            target_rel_path: ".agents/rules/batch9.md".to_owned(),
            confirmed_sha256_hex: "deadbeef".to_owned(),
        };
        let md_view = learn.markdown_viewer_widget(3, phone);
        assert_eq!(md_view.total_lines, 4);
        assert_eq!(md_view.lines.len(), 3);
    }

    #[test]
    fn companion_projects_m3b_batch10_widget_snapshots() {
        let phone = crate::widgets::MobileSurfaceForm::Phone;
        let tv = crate::widgets::MobileSurfaceForm::Tv10ft;

        let usage = MobileAmbientUsageState::from_usage(100, 50, 75_000, 100_000, "closed");
        let meter = usage.meter_gauge_widget(tv);
        assert_eq!(meter.value, 75);
        assert_eq!(meter.zone, "suboptimal");
        assert!(meter.read_only);

        let proto = MobileProtocolSurfaceState::new();
        let timeline = proto.timeline_feed_widget(4, phone);
        assert_eq!(timeline.total_events, 0);

        let ide = MobileIdeSummary::default();
        let cmd_bar = ide.command_bar_widget(phone);
        assert_eq!(cmd_bar.items.len(), 3);
        assert_eq!(cmd_bar.min_target_pt, 44);
        let section_closed = ide.collapsible_section_widget(false, 2, phone);
        assert!(section_closed.lines.is_empty());
        let section_open = ide.collapsible_section_widget(true, 2, tv);
        assert_eq!(section_open.lines.len(), 2);
        assert!(section_open.disabled);

        let catalog = MobileMarketplaceCatalog::default();
        let tags = catalog.tag_input_widget("core", phone);
        assert_eq!(tags.draft, "core");
    }

    #[test]
    fn companion_projects_m3b_batch11_widget_snapshots() {
        let phone = crate::widgets::MobileSurfaceForm::Phone;
        let tv = crate::widgets::MobileSurfaceForm::Tv10ft;

        let posture = MobilePostureState::default();
        let chip = posture.pairing_code_chip_widget("PAIR-SECRET-99", phone);
        assert_eq!(chip.display_value, "********");
        assert!(chip.masked);
        assert_eq!(chip.min_target_pt, 44);
        assert!(!chip.read_only);

        let range = posture.budget_range_widget(16, 64, tv);
        assert_eq!(range.low, 16);
        assert_eq!(range.high, 64);
        assert!(range.read_only);
        assert_eq!(range.min_target_pt, 64);

        let link = posture.docs_link_widget(phone);
        assert!(link.valid);
        assert_eq!(
            link.href.as_deref(),
            Some("https://docs.sharbh.dev/toolkit")
        );

        let catalog = MobileMarketplaceCatalog::default();
        let transfer = catalog.capability_transfer_widget(phone);
        assert_eq!(transfer.available.len(), 2);
        assert_eq!(transfer.min_target_pt, 44);

        let draft = OfflineDraft {
            idempotency_key: IdempotencyKey([2u8; 16]),
            body: "hello".to_owned(),
            requires_approval: false,
            target_vault_id: None,
            target_rel_path: Some("notes/test.md".to_owned()),
            capture_utc_date: None,
        };
        let tree = draft.metadata_json_tree_widget(4, tv);
        assert_eq!(tree.total_nodes, 3);
        assert!(tree.read_only);
        assert_eq!(tree.min_target_pt, 64);
    }

    #[test]
    fn companion_projects_m3b_batch12_widget_snapshots() {
        let phone = crate::widgets::MobileSurfaceForm::Phone;
        let tv = crate::widgets::MobileSurfaceForm::Tv10ft;

        let usage = MobileAmbientUsageState::from_usage(100, 50, 50_000, 100_000, "closed");
        let gauges = usage.radial_gauge_strip_widget(tv);
        assert_eq!(gauges.metrics[0].pct, 50);
        assert!(gauges.read_only);
        assert_eq!(gauges.min_target_pt, 64);

        let catalog = MobileMarketplaceCatalog::default();
        let bento = catalog.bento_grid_widget(4, phone);
        assert_eq!(bento.cards.len(), 2);
        assert_eq!(bento.min_target_pt, 44);
        assert!(!bento.read_only);

        let ide = MobileIdeSummary::default();
        let cmp = ide.comparison_matrix_widget(phone);
        assert!(cmp.evidence_body.is_none());
        assert_eq!(cmp.mode, "split");

        let posture = MobilePostureState::default();
        let cta = posture.island_cta_widget(phone);
        assert_eq!(
            cta.primary_href.as_deref(),
            Some("https://docs.sharbh.dev/toolkit")
        );

        let pipe = ide.pipeline_flow_widget(tv);
        assert_eq!(pipe.stages.len(), 3);
        assert!(pipe.read_only);
    }
}
