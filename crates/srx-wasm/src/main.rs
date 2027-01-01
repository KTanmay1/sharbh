#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use serde::de::DeserializeOwned;
use serde_json::json;
use srx_proto::ptc::{
    CMD_PTC_WORKER_BATCH_REP, CMD_PTC_WORKER_BATCH_REQ, CMD_PTC_WORKER_CANCEL,
    CMD_PTC_WORKER_CHECKPOINT, CMD_PTC_WORKER_DONE, CMD_PTC_WORKER_RESUME, CMD_PTC_WORKER_START,
    CMD_PTC_WORKER_SUSPEND, MAX_PTC_CAPABILITY_NAME_BYTES, MAX_PTC_DECLARED_CAPABILITIES,
    PTC_MAX_CHECKPOINT_BYTES, PTC_MAX_SCRIPT_BYTES, PtcDiagCode, PtcScriptOutcome,
    PtcWorkerBatchRep, PtcWorkerBatchReq, PtcWorkerCancel, PtcWorkerDone, PtcWorkerResumeStart,
    PtcWorkerStart, PtcWorkerSuspend,
};
use srx_proto::{
    FrameFlags, INLINE_PAYLOAD_CAP, MAX_FRAME_BYTES, ProtoVersion, RpcEnvelope, SessionId,
    SocketPlane, StreamSeqTracker, adopt_inherited_worker_fd, read_wire_frame, write_wire_frame,
};
use srx_wasm::{
    CodemodeToolHandler, DefaultCodemodePolicyGate, PtcEffectHost, PtcHostError, PtcRuntime,
    PtcVmRunner, SandboxedWasmHost, WasmError, asm_fixture,
};
use srx_wit::{
    CodemodePlan, CodemodeStep, CodemodeToolCall, ExtensionLimits, PluginManifest, PtcLimits,
    PtcOutcome, SHARBH_CORE_WIT, SigstorePin, WitCapability,
};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_WASM_PLUGIN_BYTES: u64 = 100 * 1024 * 1024;
const MAX_HUB_JSON_BYTES: u64 = 1024 * 1024;
const MAX_HUB_SIGNERS: usize = 16;
const MAX_HUB_ALLOWED_CAPS: usize = 64;
const MAX_HUB_REPO_ID_BYTES: usize = 256;
const MAX_INVOKE_ARGS_JSON_BYTES: usize = 4 * 1024;
const MAX_INVOKE_I32_ARGS: usize = 64;
const MAX_HUB_CAS_INPUTS: usize = 8;
const MAX_HUB_CAS_INPUT_BYTES: u64 = 64 * 1024;
const MAX_HUB_OUTLINER_TARGETS: usize = 8;
const MAX_HUB_OUTLINER_PAGES: usize = 8;
const MAX_HUB_OUTLINER_PAGE_BYTES: u64 = 64 * 1024;

fn is_unsafe_path_str(path: &str) -> bool {
    path.is_empty()
        || path.len() > 4_096
        || path.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FEFF}'
                        | '\u{FFF9}'..='\u{FFFB}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
}

fn is_native_binary_header(header: &[u8; 8]) -> bool {
    let is_elf = header[0..4] == *b"\x7fELF";
    let is_macho = matches!(
        &header[0..4],
        [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
    );
    let is_pe = header[0..2] == *b"MZ";
    is_elf || is_macho || is_pe
}

struct SelfTestToolHandler;

impl CodemodeToolHandler for SelfTestToolHandler {
    fn invoke_tool(&self, call: &CodemodeToolCall) -> Result<serde_json::Value, WasmError> {
        Ok(json!({ "tool": call.tool_name, "args": call.args_json }))
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

fn make_manifest(id: &str, wasm: &[u8], caps: Vec<WitCapability>) -> PluginManifest {
    let sha = sha256_bytes(wasm);
    PluginManifest {
        plugin_id: id.to_owned(),
        version: "1.0.0".to_owned(),
        wit_world: "sharbh:core/plugin@1.0.0".to_owned(),
        wasm_sha256: sha,
        declared_capabilities: caps,
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: sha,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    }
}

fn run_self_test() -> Result<(), String> {
    let seed = [0x31u8; 32];
    let sk_bytes = sha256_bytes(&seed);
    let _ = sk_bytes;
    // Generate deterministic manifest signature using inline SHA-256 Ed25519 key is tested
    // inside `crates/srx-wasm/tests/wasm_host.rs`; here verify unsigned rejection, fuel/memory
    // bounds, and Codemode chaining without pulling `ed25519-dalek` into binary runtime deps.
    let add_wasm = asm_fixture::add_module();
    let _ = srx_wasm::ParsedWasmModule::parse(&add_wasm)
        .map_err(|e| format!("clean-twin add module failed: {e}"))?;
    let mut bad_sec8 = srx_wasm::WASM_MAGIC.to_vec();
    bad_sec8.extend_from_slice(&[8, 1, 0]);
    if srx_wasm::ParsedWasmModule::parse(&bad_sec8).is_ok() {
        return Err("expected SRX-ASSURE-07 to reject wasm section 8".to_owned());
    }
    let unsigned = make_manifest("acme/unsigned-plugin", &add_wasm, vec![]);
    let host = SandboxedWasmHost::new(Vec::new());
    if host
        .verify_and_load_manifest_and_wasm(&unsigned, &add_wasm)
        .is_ok()
    {
        return Err("expected unsigned plugin to be rejected".to_owned());
    }

    let spin_module = srx_wasm::ParsedWasmModule::parse(&asm_fixture::infinite_loop_module())
        .map_err(|e| e.to_string())?;
    let mut null = srx_wasm::NullHostDispatcher;
    let spin_limits = ExtensionLimits {
        fuel_budget: 25,
        ..ExtensionLimits::default()
    };
    match spin_module.execute_export("spin", &[], &spin_limits, &mut null) {
        Err(WasmError::FuelExhausted) => {}
        other => return Err(format!("expected FuelExhausted, got {other:?}")),
    }

    let mem_module = srx_wasm::ParsedWasmModule::parse(&asm_fixture::memory_grow_module(1))
        .map_err(|e| e.to_string())?;
    let mem_limits = ExtensionLimits {
        max_linear_memory_bytes: 65_536,
        ..ExtensionLimits::default()
    };
    match mem_module.execute_export("grow", &[2], &mem_limits, &mut null) {
        Err(WasmError::MemoryLimitExceeded) => {}
        other => return Err(format!("expected MemoryLimitExceeded, got {other:?}")),
    }

    let cap = WitCapability::ToolInvoke {
        tool_name: "read_file".to_owned(),
    };
    let plan = CodemodePlan {
        plan_id: "selftest".to_owned(),
        declared_capabilities: vec![cap.clone()],
        steps: vec![
            CodemodeStep {
                step_id: "s1".to_owned(),
                capability: cap.clone(),
                tool_name: "read_file".to_owned(),
                args_json: json!({ "path": "a.rs" }),
                bind_output_as: None,
                requires_approval: false,
            },
            CodemodeStep {
                step_id: "s2".to_owned(),
                capability: cap,
                tool_name: "read_file".to_owned(),
                args_json: json!({ "prev": "$prev" }),
                bind_output_as: None,
                requires_approval: false,
            },
        ],
    };
    let runner = PtcVmRunner::new(
        Arc::new(SelfTestToolHandler),
        Arc::new(DefaultCodemodePolicyGate),
    );
    let script = serde_json::to_string(&plan).map_err(|e| e.to_string())?;
    match runner.run_script(SessionId([1u8; 16]), &script, &PtcLimits::default()) {
        Ok(PtcOutcome::Completed { steps_used: 2, .. }) => {}
        other => return Err(format!("expected Completed(2), got {other:?}")),
    }

    let js_script = r#"
const res = await tools.call("read_file", { path: "lib.rs" });
return { tool: res.tool, len: res.tool.length };
"#;
    match runner.run_script(SessionId([1u8; 16]), js_script, &PtcLimits::default()) {
        Ok(PtcOutcome::Completed {
            output_json,
            steps_used: 1,
        }) => {
            let v: serde_json::Value =
                serde_json::from_slice(&output_json).map_err(|e| e.to_string())?;
            if v["tool"] != "read_file" || v["len"] != 9 {
                return Err(format!("unexpected ptc-js/v1 self-test output: {v}"));
            }
        }
        other => return Err(format!("expected ptc-js/v1 Completed(1), got {other:?}")),
    }

    #[cfg(feature = "aot-wasmtime")]
    {
        let host = srx_wasm::WasmtimeAotHost::new().map_err(|e| e.to_string())?;
        let add_res = host
            .execute_i32_export(&add_wasm, "add", &[20, 22], &ExtensionLimits::default())
            .map_err(|e| e.to_string())?;
        if add_res.values != vec![42] || add_res.fuel_used == 0 {
            return Err(format!("unexpected wasmtime add result: {add_res:?}"));
        }
        let spin_aot_limits = ExtensionLimits {
            fuel_budget: 200,
            ..ExtensionLimits::default()
        };
        if host.execute_i32_export(
            &asm_fixture::infinite_loop_module(),
            "spin",
            &[],
            &spin_aot_limits,
        ) != Err(WasmError::FuelExhausted)
        {
            return Err("expected wasmtime FuelExhausted on spin".to_owned());
        }
        let grow_res = host
            .execute_i32_export(
                &asm_fixture::memory_grow_module(1),
                "grow",
                &[4],
                &mem_limits,
            )
            .map_err(|e| e.to_string())?;
        if grow_res.values != vec![-1] {
            return Err(format!(
                "expected wasmtime memory.grow -1, got {grow_res:?}"
            ));
        }
        if host
            .compile_portable_wasm_to_cwasm_bytes(b"\x7fELF\x02\x01\x01\x00")
            .is_ok()
        {
            return Err("expected wasmtime to reject native ELF header".to_owned());
        }
        let trigger_host = host.clone();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_bg = std::sync::Arc::clone(&finished);
        let revoker = std::thread::spawn(move || {
            for _ in 0..250 {
                if finished_bg.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                trigger_host.trigger_crl_revoke_interrupt();
            }
        });
        let epoch_limits = ExtensionLimits {
            fuel_budget: srx_wit::HARD_MAX_FUEL_BUDGET,
            ..ExtensionLimits::default()
        };
        let epoch_res = host.execute_i32_export(
            &asm_fixture::infinite_loop_module(),
            "spin",
            &[],
            &epoch_limits,
        );
        finished.store(true, std::sync::atomic::Ordering::Release);
        let _ = revoker.join();
        if epoch_res != Err(WasmError::Timeout) {
            return Err(format!(
                "expected wasmtime epoch Timeout on CRL interrupt, got {epoch_res:?}"
            ));
        }
    }

    let v2_engine =
        Arc::new(srx_policy::CedarPolicyEngine::new([0x21u8; 32]).map_err(|e| e.to_string())?);
    let v2_attrs = srx_policy::PluginEntityAttrs {
        plugin_id: "srx/selftest-v2".to_owned(),
        cas_digest: "aa".repeat(32),
        signed: true,
        revoked: false,
        quarantined: false,
        trust_origin: "hub_verified".to_owned(),
        repo_id: "Tantrh/plugins".to_owned(),
        granted_caps: std::collections::BTreeSet::new(),
    };
    let v2_gate = srx_wasm::CedarWasiV2PolicyGate::new(
        Arc::clone(&v2_engine),
        v2_attrs.clone(),
        SessionId([1u8; 16]),
        srx_policy::PluginCrlState::Fresh,
        0,
    );
    if srx_wasm::WasiV2PolicyGate::check_action(&v2_gate, "tool_invoke", "docs.find")
        != Ok(srx_wit::WitPolicyGateVerdict::Permit)
    {
        return Err("expected Cedar v2 gate Permit on Fresh tool_invoke".to_owned());
    }
    let stale_gate = v2_gate.with_crl_state(srx_policy::PluginCrlState::Stale);
    if srx_wasm::WasiV2PolicyGate::check_action(&stale_gate, "tool_invoke", "docs.find")
        != Ok(srx_wit::WitPolicyGateVerdict::Forbid)
    {
        return Err("expected Cedar v2 gate Forbid on Stale tool_invoke".to_owned());
    }
    if srx_wasm::WasiV2PolicyGate::check_action(&stale_gate, "read_cas", "blob-1")
        != Ok(srx_wit::WitPolicyGateVerdict::Permit)
    {
        return Err("expected Cedar v2 gate Permit on Stale read_cas".to_owned());
    }
    let revoked_gate = srx_wasm::CedarWasiV2PolicyGate::new(
        v2_engine,
        srx_policy::PluginEntityAttrs {
            revoked: true,
            ..v2_attrs
        },
        SessionId([1u8; 16]),
        srx_policy::PluginCrlState::Fresh,
        0,
    );
    if srx_wasm::WasiV2PolicyGate::check_action(&revoked_gate, "read_cas", "blob-1")
        != Ok(srx_wit::WitPolicyGateVerdict::Forbid)
    {
        return Err("expected Cedar v2 gate Forbid on revoked plugin".to_owned());
    }

    let mut ev_log = srx_wasm::InvocationEventLog::new();
    ev_log
        .emit(
            "audit.selftest",
            "{\"tok\":\"ghp_\u{202E}abcdefghijklmnopqrstuvwxyz1234567890\"}",
        )
        .map_err(|e| e.to_string())?;
    let ev = ev_log
        .events()
        .first()
        .ok_or_else(|| "expected one self-test event".to_owned())?;
    if ev.redacted_hits == 0
        || ev.payload_json.contains("ghp_")
        || ev.payload_json.contains('\u{202E}')
    {
        return Err("expected InvocationEventLog sanitize-before-redact scrub".to_owned());
    }

    let mut ui_slots = srx_wasm::InvocationUiSlotHost::new();
    let ui_allow = srx_wasm::AllowlistPolicyGate::new(
        ["ui_slot_patch".to_owned()],
        std::iter::empty(),
        std::iter::empty(),
    );
    if ui_slots
        .patch_slot(
            "panel.selftest",
            r#"{"html":"<script>alert(1)</script>"}"#,
            &ui_allow,
        )
        .is_ok()
    {
        return Err("expected InvocationUiSlotHost to reject <script> markup".to_owned());
    }

    let mut outliner = srx_wasm::InvocationOutlinerHost::new();
    outliner
        .register_page(
            "arch",
            "- Overview TODO\n- token ghp_1234567890abcdef1234567890abcdef1234\n",
        )
        .map_err(|e| e.to_string())?;
    let outliner_allow = srx_wasm::AllowlistPolicyGate::new(
        [
            "outliner_get_page".to_owned(),
            "outliner_run_query".to_owned(),
        ],
        std::iter::empty(),
        std::iter::empty(),
    );
    let page = outliner
        .get_page("arch", &outliner_allow)
        .map_err(|e| e.to_string())?;
    if !page.contains("Overview TODO") || page.contains("ghp_") {
        return Err("expected InvocationOutlinerHost get_page secret redaction".to_owned());
    }
    if outliner
        .run_query(":view (fn [r] r)", 10, &outliner_allow)
        .is_ok()
    {
        return Err("expected InvocationOutlinerHost to block :view lambdas".to_owned());
    }
    let query_json = outliner
        .run_query("TODO", 10, &outliner_allow)
        .map_err(|e| e.to_string())?;
    if !query_json.contains("\"slug\":\"arch\"") {
        return Err("expected InvocationOutlinerHost run_query match for arch".to_owned());
    }

    Ok(())
}

fn validate_no_symlink_ancestors(dir: &Path, label: &str) -> Result<(), String> {
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() || ancestor == Path::new("/") {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(ancestor.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|e| format!("cannot stat {label} ancestor '{}': {e}", ancestor.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "{label} ancestor must be a real non-symlink directory: '{}'",
                ancestor.display()
            ));
        }
    }
    Ok(())
}

fn validate_input_file_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if is_unsafe_path_str(&raw)
        || raw.trim() != raw.as_ref()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("unsafe or empty {label} path rejected"));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        validate_no_symlink_ancestors(parent, label)?;
    }
    Ok(())
}

fn read_portable_wasm_nofollow(path: &Path) -> Result<Vec<u8>, String> {
    validate_input_file_path(path, "wasm plugin")?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink rejected: '{}'", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("non-regular file rejected: '{}'", path.display()));
    }
    if meta.len() > MAX_WASM_PLUGIN_BYTES {
        return Err(format!(
            "wasm plugin exceeds max size ({} bytes)",
            MAX_WASM_PLUGIN_BYTES
        ));
    }
    let mut file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened '{}': {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!("non-regular file rejected: '{}'", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            return Err(format!(
                "wasm plugin changed during open (TOCTOU detected): '{}'",
                path.display()
            ));
        }
    }
    if opened_meta.len() > MAX_WASM_PLUGIN_BYTES {
        return Err(format!(
            "wasm plugin exceeds max size ({} bytes)",
            MAX_WASM_PLUGIN_BYTES
        ));
    }
    let mut header = [0u8; 8];
    let mut read_hdr = 0usize;
    while read_hdr < header.len() {
        match file.read(&mut header[read_hdr..]) {
            Ok(0) => {
                return Err(
                    "wasm plugin is too short to be a valid portable WebAssembly binary".to_owned(),
                );
            }
            Ok(n) => read_hdr += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read '{}': {e}", path.display())),
        }
    }
    if is_native_binary_header(&header) {
        return Err(format!(
            "precompiled native or .cwasm binary rejected: '{}'",
            path.display()
        ));
    }
    let initial_cap = usize::try_from(opened_meta.len())
        .unwrap_or(0)
        .min(1024 * 1024)
        .max(header.len());
    let mut bytes = Vec::with_capacity(initial_cap);
    bytes.extend_from_slice(&header);
    file.take(MAX_WASM_PLUGIN_BYTES.saturating_sub(7))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if bytes.len() as u64 > MAX_WASM_PLUGIN_BYTES {
        return Err(format!(
            "wasm plugin exceeds max size ({} bytes)",
            MAX_WASM_PLUGIN_BYTES
        ));
    }
    Ok(bytes)
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    hex_encode_32(&sha256_bytes(bytes))
}

fn hex_encode_32(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn read_regular_file_nofollow(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    validate_input_file_path(path, label)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {label} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink rejected for {label}: '{}'",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "non-regular file rejected for {label}: '{}'",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!("{label} exceeds max size ({max_bytes} bytes)"));
    }
    srx_sys::read_regular_file_capped(path, max_bytes, label)
        .map_err(|e| format!("cannot read {label} '{}': {e}", path.display()))
}

fn decode_hex_32(raw: &str) -> Result<[u8; 32], String> {
    let s = raw;
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("trusted signer key must be 64 hexadecimal characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let start = idx * 2;
        *slot = u8::from_str_radix(&s[start..start + 2], 16)
            .map_err(|e| format!("invalid hex byte in trusted signer key: {e}"))?;
    }
    if out == [0u8; 32] {
        return Err("trusted signer key must not be all-zero".to_owned());
    }
    Ok(out)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HubOutlinerTargetSpec {
    rel_path: String,
    current_blake3_hex: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HubOutlinerPageSpec {
    slug: String,
    body_path: String,
}

struct HubInvocationSeeds {
    cas_inputs: Vec<Vec<u8>>,
    outliner_targets: Vec<(String, [u8; 32])>,
    outliner_pages: Vec<(String, String)>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HubPluginVerifySpec {
    hub_manifest_path: String,
    plugin_manifest_path: String,
    wasm_path: String,
    cedar_policy_path: String,
    #[serde(default)]
    revocation_path: Option<String>,
    trusted_signers_hex: Vec<String>,
    allowed_capabilities: Vec<String>,
    #[serde(default)]
    allow_wasi_plugins: bool,
    #[serde(default)]
    repo_id: String,
    #[serde(default)]
    cas_inputs: Vec<String>,
    #[serde(default)]
    outliner_targets: Vec<HubOutlinerTargetSpec>,
    #[serde(default)]
    outliner_pages: Vec<HubOutlinerPageSpec>,
    #[serde(default)]
    sigstore_bundle_path: Option<String>,
    #[serde(default)]
    sigstore_trusted_root_path: Option<String>,
    #[serde(default)]
    crl_state: Option<String>,
    #[serde(default)]
    now_utc_secs: Option<i64>,
}

fn parse_crl_state(raw: Option<&str>) -> Result<srx_policy::PluginCrlState, String> {
    match raw {
        None | Some("fresh") => Ok(srx_policy::PluginCrlState::Fresh),
        Some("stale") => Ok(srx_policy::PluginCrlState::Stale),
        Some("unbound_local") => Ok(srx_policy::PluginCrlState::UnboundLocal),
        Some(other) => Err(format!(
            "invalid crl_state '{other}' (expected fresh, stale, or unbound_local)"
        )),
    }
}

fn crl_state_str(state: srx_policy::PluginCrlState) -> &'static str {
    match state {
        srx_policy::PluginCrlState::Fresh => "fresh",
        srx_policy::PluginCrlState::Stale => "stale",
        srx_policy::PluginCrlState::UnboundLocal => "unbound_local",
    }
}

fn sanitize_terminal_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{00AD}'
                        | '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FEFF}'
                        | '\u{FFF9}'..='\u{FFFB}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
        .collect()
}

fn validate_cwasm_cache_dir(dir: &Path) -> Result<(), String> {
    let raw = dir.to_string_lossy();
    if is_unsafe_path_str(&raw)
        || raw.trim() != raw.as_ref()
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("unsafe or empty cwasm cache dir path rejected".to_owned());
    }
    validate_no_symlink_ancestors(dir, "cwasm cache dir")?;
    Ok(())
}

fn load_and_activate_hub_plugin(
    spec_path: &str,
    cwasm_cache_dir: Option<&Path>,
    require_sigstore: bool,
) -> Result<
    (
        SandboxedWasmHost,
        srx_wasm::HubWasiActivation,
        PluginManifest,
        String,
        HubInvocationSeeds,
    ),
    String,
> {
    if let Some(dir) = cwasm_cache_dir {
        validate_cwasm_cache_dir(dir)?;
    }
    let spec_bytes =
        read_regular_file_nofollow(Path::new(spec_path), MAX_HUB_JSON_BYTES, "hub verify spec")?;
    let spec: HubPluginVerifySpec =
        serde_json::from_slice(&spec_bytes).map_err(|e| format!("invalid hub verify spec: {e}"))?;
    if spec.trusted_signers_hex.is_empty() || spec.trusted_signers_hex.len() > MAX_HUB_SIGNERS {
        return Err(format!(
            "trusted_signers_hex count must be in 1..={MAX_HUB_SIGNERS}"
        ));
    }
    let mut trusted_signers = Vec::with_capacity(spec.trusted_signers_hex.len());
    for raw in &spec.trusted_signers_hex {
        trusted_signers.push(decode_hex_32(raw)?);
    }
    if spec.allowed_capabilities.len() > MAX_HUB_ALLOWED_CAPS {
        return Err(format!(
            "allowed_capabilities count exceeds {MAX_HUB_ALLOWED_CAPS}"
        ));
    }
    if spec.repo_id.len() > MAX_HUB_REPO_ID_BYTES
        || (!spec.repo_id.is_empty()
            && (spec.repo_id.trim() != spec.repo_id || is_unsafe_path_str(&spec.repo_id)))
    {
        return Err("invalid or unsafe repo_id".to_owned());
    }
    if spec.cas_inputs.len() > MAX_HUB_CAS_INPUTS {
        return Err(format!("cas_inputs count exceeds {MAX_HUB_CAS_INPUTS}"));
    }
    let mut cas_inputs = Vec::with_capacity(spec.cas_inputs.len());
    for path in &spec.cas_inputs {
        cas_inputs.push(read_regular_file_nofollow(
            Path::new(path),
            MAX_HUB_CAS_INPUT_BYTES,
            "cas input",
        )?);
    }
    if spec.outliner_targets.len() > MAX_HUB_OUTLINER_TARGETS {
        return Err(format!(
            "outliner_targets count exceeds {MAX_HUB_OUTLINER_TARGETS}"
        ));
    }
    let mut outliner_targets = Vec::with_capacity(spec.outliner_targets.len());
    let mut outliner_validator = srx_wasm::InvocationOutlinerHost::new();
    for target in &spec.outliner_targets {
        let blake3 = decode_hex_32(&target.current_blake3_hex)?;
        outliner_validator
            .register_target(&target.rel_path, blake3)
            .map_err(|e| format!("invalid outliner target: {e}"))?;
        outliner_targets.push((target.rel_path.clone(), blake3));
    }
    if spec.outliner_pages.len() > MAX_HUB_OUTLINER_PAGES {
        return Err(format!(
            "outliner_pages count exceeds {MAX_HUB_OUTLINER_PAGES}"
        ));
    }
    let mut outliner_pages = Vec::with_capacity(spec.outliner_pages.len());
    for page in &spec.outliner_pages {
        let bytes = read_regular_file_nofollow(
            Path::new(&page.body_path),
            MAX_HUB_OUTLINER_PAGE_BYTES,
            "outliner page",
        )?;
        let body =
            String::from_utf8(bytes).map_err(|_| "outliner page must be valid UTF-8".to_owned())?;
        outliner_validator
            .register_page(&page.slug, &body)
            .map_err(|e| format!("invalid outliner page: {e}"))?;
        outliner_pages.push((page.slug.clone(), body));
    }

    let hub_bytes = read_regular_file_nofollow(
        Path::new(&spec.hub_manifest_path),
        MAX_HUB_JSON_BYTES,
        "hub manifest",
    )?;
    let hub_manifest: srx_proto::HubManifest =
        serde_json::from_slice(&hub_bytes).map_err(|e| format!("invalid hub manifest: {e}"))?;

    let plugin_bytes = read_regular_file_nofollow(
        Path::new(&spec.plugin_manifest_path),
        MAX_HUB_JSON_BYTES,
        "plugin manifest",
    )?;
    let plugin_manifest: PluginManifest = serde_json::from_slice(&plugin_bytes)
        .map_err(|e| format!("invalid plugin manifest: {e}"))?;

    let cedar_bytes = read_regular_file_nofollow(
        Path::new(&spec.cedar_policy_path),
        MAX_HUB_JSON_BYTES,
        "cedar policy",
    )?;
    let cedar_src = core::str::from_utf8(&cedar_bytes)
        .map_err(|_| "cedar policy must be valid UTF-8".to_owned())?;

    let revocation = match spec.revocation_path.as_deref() {
        Some(rev_path) => {
            let rev_bytes = read_regular_file_nofollow(
                Path::new(rev_path),
                MAX_HUB_JSON_BYTES,
                "revocation metadata",
            )?;
            let parsed: srx_proto::TufRevocationMetadata = serde_json::from_slice(&rev_bytes)
                .map_err(|e| format!("invalid revocation metadata: {e}"))?;
            Some(parsed)
        }
        None => None,
    };

    let sigstore_pair = match (
        spec.sigstore_bundle_path.as_deref(),
        spec.sigstore_trusted_root_path.as_deref(),
    ) {
        (Some(bundle_path), Some(root_path)) => {
            let bundle_bytes = read_regular_file_nofollow(
                Path::new(bundle_path),
                srx_policy::MAX_SIGSTORE_BUNDLE_BYTES as u64,
                "sigstore bundle",
            )?;
            let bundle: srx_policy::OfflineSigstoreBundle =
                serde_json::from_slice(&bundle_bytes)
                    .map_err(|e| format!("invalid sigstore bundle: {e}"))?;
            let root_bytes = read_regular_file_nofollow(
                Path::new(root_path),
                srx_policy::MAX_SIGSTORE_BUNDLE_BYTES as u64,
                "sigstore trusted root",
            )?;
            let root: srx_policy::OfflineSigstoreTrustedRoot = serde_json::from_slice(&root_bytes)
                .map_err(|e| format!("invalid sigstore trusted root: {e}"))?;
            Some((bundle, root))
        }
        (None, None) if require_sigstore => {
            return Err(
                "offline Sigstore verification required: set both sigstore_bundle_path and sigstore_trusted_root_path"
                    .to_owned(),
            );
        }
        (None, None) => None,
        _ => {
            return Err(
                "sigstore_bundle_path and sigstore_trusted_root_path must both be provided"
                    .to_owned(),
            );
        }
    };

    let wasm_bytes = read_portable_wasm_nofollow(Path::new(&spec.wasm_path))?;
    let sha256 = sha256_hex_lower(&wasm_bytes);
    let allowed_caps: std::collections::BTreeSet<String> =
        spec.allowed_capabilities.iter().cloned().collect();
    let receipt_key = trusted_signers[0];

    let host = SandboxedWasmHost::new(trusted_signers);
    #[cfg(feature = "aot-wasmtime")]
    let host = if let Some(dir) = cwasm_cache_dir {
        host.with_cwasm_cache_dir(dir.to_path_buf())
    } else {
        host
    };
    #[cfg(not(feature = "aot-wasmtime"))]
    let _ = cwasm_cache_dir;

    let crl_state = parse_crl_state(spec.crl_state.as_deref())?;
    let now_ns = match spec.now_utc_secs {
        Some(secs) => {
            if secs <= 0 {
                return Err("now_utc_secs must be positive".to_owned());
            }
            secs.checked_mul(1_000_000_000)
                .ok_or_else(|| "now_utc_secs overflows i64 nanoseconds".to_owned())?
        }
        None => 0,
    };

    let act = srx_wasm::activate_hub_wasi_plugin(
        &host,
        &srx_wasm::HubWasiActivationRequest {
            hub_manifest: &hub_manifest,
            plugin_manifest: &plugin_manifest,
            wasm_bytes: &wasm_bytes,
            cedar_policy_src: cedar_src,
            allowed_capabilities: &allowed_caps,
            allow_wasi_plugins: spec.allow_wasi_plugins,
            revocation: revocation.as_ref(),
            crl_state,
            receipt_verifying_key: receipt_key,
            session_id: SessionId([0u8; 16]),
            now_ns,
            repo_id: &spec.repo_id,
            sigstore: sigstore_pair.as_ref().map(|(b, r)| (b, r)),
        },
    )
    .map_err(|e| e.to_string())?;

    Ok((
        host,
        act,
        plugin_manifest,
        sha256,
        HubInvocationSeeds {
            cas_inputs,
            outliner_targets,
            outliner_pages,
        },
    ))
}

struct VerifyHubCliArgs<'a> {
    spec_path: &'a str,
    require_sigstore: bool,
    json_output: bool,
}

fn parse_verify_hub_plugin_args<'a>(args: &'a [&'a str]) -> Result<VerifyHubCliArgs<'a>, String> {
    let Some((&spec_path, rest)) = args.split_first() else {
        return Err("missing <spec.json> path for --verify-hub-plugin".to_owned());
    };
    if spec_path.starts_with('-') || spec_path.trim() != spec_path || is_unsafe_path_str(spec_path)
    {
        return Err("invalid <spec.json> path for --verify-hub-plugin".to_owned());
    }
    let mut require_sigstore = false;
    let mut json_output = false;
    for &flag in rest {
        match flag {
            "--require-sigstore" => {
                if require_sigstore {
                    return Err("duplicate --require-sigstore flag".to_owned());
                }
                require_sigstore = true;
            }
            "--json" => {
                if json_output {
                    return Err("duplicate --json flag".to_owned());
                }
                json_output = true;
            }
            other => {
                return Err(format!("unknown flag '{other}' for --verify-hub-plugin"));
            }
        }
    }
    Ok(VerifyHubCliArgs {
        spec_path,
        require_sigstore,
        json_output,
    })
}

fn run_verify_hub_plugin(
    spec_path: &str,
    require_sigstore: bool,
    json_output: bool,
) -> Result<(), String> {
    let (host, act, _plugin_manifest, sha256, _seeds) =
        load_and_activate_hub_plugin(spec_path, None, require_sigstore)?;

    if json_output {
        let payload = json!({
            "verified": true,
            "plugin_id": act.plugin_id,
            "world": act.world.as_str(),
            "sha256": sha256,
            "aot_enabled": host.aot_enabled(),
            "fuel_budget": act.effective_limits.fuel_budget,
            "max_linear_memory_bytes": act.effective_limits.max_linear_memory_bytes,
            "sigstore_verified": act.sigstore.is_some(),
            "sigstore_signer_id": act.sigstore.as_ref().map(|s| s.signer_id.as_str()),
            "sigstore_rekor_integrated_ns": act.sigstore.as_ref().map(|s| s.rekor_integrated_ns),
            "crl_state": crl_state_str(act.policy_gate.crl_state()),
        });
        let rendered = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "OK: hub wasi plugin verified id={} world={} sha256={sha256} aot_enabled={} sigstore_verified={}",
            sanitize_terminal_text(&act.plugin_id),
            sanitize_terminal_text(act.world.as_str()),
            host.aot_enabled(),
            act.sigstore.is_some()
        );
    }
    Ok(())
}

struct InvokeHubCliArgs<'a> {
    spec_path: &'a str,
    export_name: &'a str,
    args_json: Option<&'a str>,
    cwasm_cache_dir: Option<&'a str>,
    require_sigstore: bool,
    json_output: bool,
}

fn parse_invoke_hub_plugin_args<'a>(args: &'a [&'a str]) -> Result<InvokeHubCliArgs<'a>, String> {
    let Some((&spec_path, rest)) = args.split_first() else {
        return Err("missing <spec.json> path for --invoke-hub-plugin".to_owned());
    };
    if spec_path.starts_with('-') || spec_path.trim() != spec_path || is_unsafe_path_str(spec_path)
    {
        return Err("invalid <spec.json> path for --invoke-hub-plugin".to_owned());
    }
    let mut export_name: Option<&'a str> = None;
    let mut args_json: Option<&'a str> = None;
    let mut cwasm_cache_dir: Option<&'a str> = None;
    let mut require_sigstore = false;
    let mut json_output = false;
    let mut idx = 0usize;
    while idx < rest.len() {
        match rest[idx] {
            "--export" => {
                if export_name.is_some() {
                    return Err("duplicate --export flag".to_owned());
                }
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --export".to_owned())?;
                export_name = Some(val);
                idx += 2;
            }
            "--args-json" => {
                if args_json.is_some() {
                    return Err("duplicate --args-json flag".to_owned());
                }
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --args-json".to_owned())?;
                args_json = Some(val);
                idx += 2;
            }
            "--cwasm-cache-dir" => {
                if cwasm_cache_dir.is_some() {
                    return Err("duplicate --cwasm-cache-dir flag".to_owned());
                }
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --cwasm-cache-dir".to_owned())?;
                cwasm_cache_dir = Some(val);
                idx += 2;
            }
            "--require-sigstore" => {
                if require_sigstore {
                    return Err("duplicate --require-sigstore flag".to_owned());
                }
                require_sigstore = true;
                idx += 1;
            }
            "--json" => {
                if json_output {
                    return Err("duplicate --json flag".to_owned());
                }
                json_output = true;
                idx += 1;
            }
            other => {
                return Err(format!("unknown flag '{other}' for --invoke-hub-plugin"));
            }
        }
    }
    let export_name =
        export_name.ok_or_else(|| "missing required --export <name> flag".to_owned())?;
    if export_name.is_empty()
        || export_name.len() > 128
        || export_name.trim() != export_name
        || export_name.chars().any(char::is_whitespace)
        || is_unsafe_path_str(export_name)
    {
        return Err("invalid export name".to_owned());
    }
    Ok(InvokeHubCliArgs {
        spec_path,
        export_name,
        args_json,
        cwasm_cache_dir,
        require_sigstore,
        json_output,
    })
}

struct EvalV1CliArgs<'a> {
    wasm_path: &'a str,
    input_path: &'a str,
    fuel_override: Option<u64>,
    max_mem_override: Option<u64>,
    json_output: bool,
}

fn parse_eval_v1_args<'a>(args: &'a [&'a str]) -> Result<EvalV1CliArgs<'a>, String> {
    let Some((&wasm_path, rest)) = args.split_first() else {
        return Err("missing <wasm-path> for --eval-v1".to_owned());
    };
    if wasm_path.starts_with('-') || is_unsafe_path_str(wasm_path) {
        return Err("invalid <wasm-path> for --eval-v1".to_owned());
    }
    let mut input_path: Option<&'a str> = None;
    let mut fuel_override: Option<u64> = None;
    let mut max_mem_override: Option<u64> = None;
    let mut json_output = false;
    let mut idx = 0usize;
    while idx < rest.len() {
        match rest[idx] {
            "--input" => {
                if input_path.is_some() {
                    return Err("duplicate --input flag".to_owned());
                }
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --input".to_owned())?;
                if is_unsafe_path_str(val) {
                    return Err("invalid --input path".to_owned());
                }
                input_path = Some(val);
                idx += 2;
            }
            "--fuel" => {
                if fuel_override.is_some() {
                    return Err("duplicate --fuel flag".to_owned());
                }
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --fuel".to_owned())?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --fuel value '{val}': {e}"))?;
                fuel_override = Some(parsed);
                idx += 2;
            }
            "--max-mem-bytes" => {
                if max_mem_override.is_some() {
                    return Err("duplicate --max-mem-bytes flag".to_owned());
                }
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --max-mem-bytes".to_owned())?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --max-mem-bytes value '{val}': {e}"))?;
                max_mem_override = Some(parsed);
                idx += 2;
            }
            "--json" => {
                if json_output {
                    return Err("duplicate --json flag".to_owned());
                }
                json_output = true;
                idx += 1;
            }
            other => {
                return Err(format!("unknown flag '{other}' for --eval-v1"));
            }
        }
    }
    let input_path = input_path.ok_or_else(|| "missing required --input <path> flag".to_owned())?;
    Ok(EvalV1CliArgs {
        wasm_path,
        input_path,
        fuel_override,
        max_mem_override,
        json_output,
    })
}

fn read_regular_bytes_capped(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    if is_unsafe_path_str(&path.to_string_lossy()) {
        return Err("unsafe or empty input path rejected".to_owned());
    }
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink rejected: '{}'", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("non-regular file rejected: '{}'", path.display()));
    }
    let max_u64 = max_bytes as u64;
    if meta.len() > max_u64 {
        return Err(format!(
            "input exceeds max size ({max_bytes} bytes): '{}'",
            path.display()
        ));
    }
    let file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened '{}': {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!("non-regular file rejected: '{}'", path.display()));
    }
    let mut buf = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "input exceeds max size ({max_bytes} bytes): '{}'",
            path.display()
        ));
    }
    Ok(buf)
}

fn run_eval_v1_cli(args: &EvalV1CliArgs<'_>) -> Result<bool, String> {
    let wasm_bytes = read_portable_wasm_nofollow(Path::new(args.wasm_path))?;
    let payload = read_regular_bytes_capped(
        Path::new(args.input_path),
        srx_wasm::MAX_EVAL_V1_PAYLOAD_BYTES,
    )?;
    let mut limits = ExtensionLimits::default();
    if let Some(fuel) = args.fuel_override {
        limits.fuel_budget = fuel;
    }
    if let Some(max_mem) = args.max_mem_override {
        limits.max_linear_memory_bytes = max_mem;
    }
    limits
        .validate()
        .map_err(|e| format!("invalid extension limits: {e}"))?;
    let outcome = srx_wasm::run_eval_v1(&wasm_bytes, &payload, &limits)
        .map_err(|e| format!("srx_eval_v1 execution failed: {e}"))?;
    if args.json_output {
        let rendered = serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "srx_eval_v1: passed={} status_code={} fuel_used={} memory_pages={} backend={:?}",
            outcome.passed,
            outcome.status_code,
            outcome.fuel_used,
            outcome.memory_pages,
            outcome.backend
        );
    }
    Ok(outcome.passed)
}

fn run_invoke_hub_plugin(
    spec_path: &str,
    export_name: &str,
    args_json: Option<&str>,
    cwasm_cache_dir: Option<&str>,
    require_sigstore: bool,
    json_output: bool,
) -> Result<(), String> {
    if export_name.is_empty()
        || export_name.len() > 128
        || export_name.trim() != export_name
        || export_name.chars().any(char::is_whitespace)
        || is_unsafe_path_str(export_name)
    {
        return Err("invalid export name".to_owned());
    }
    let raw_args = args_json.unwrap_or("[]");
    if raw_args.len() > MAX_INVOKE_ARGS_JSON_BYTES {
        return Err(format!(
            "args-json exceeds max size ({MAX_INVOKE_ARGS_JSON_BYTES} bytes)"
        ));
    }
    if raw_args.chars().any(|c| {
        (c.is_control() && !matches!(c, ' ' | '\t' | '\r' | '\n'))
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FEFF}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            )
    }) {
        return Err("args-json contains forbidden control or invisible chars".to_owned());
    }
    let i32_args: Vec<i32> = serde_json::from_str(raw_args)
        .map_err(|e| format!("invalid --args-json i32 array: {e}"))?;
    if i32_args.len() > MAX_INVOKE_I32_ARGS {
        return Err(format!(
            "args-json count exceeds {MAX_INVOKE_I32_ARGS} i32 items"
        ));
    }
    let payload = serde_json::to_vec(&i32_args).map_err(|e| e.to_string())?;

    let (host, act, plugin_manifest, sha256, seeds) =
        load_and_activate_hub_plugin(spec_path, cwasm_cache_dir.map(Path::new), require_sigstore)?;
    let effective_crl_state = act.policy_gate.crl_state();
    let mut ctx = srx_wasm::V2InvocationContext::new(act.policy_gate);
    let mut cas_input_handles = Vec::with_capacity(seeds.cas_inputs.len());
    for bytes in seeds.cas_inputs {
        let handle = ctx
            .cas_table
            .create_handle(bytes)
            .map_err(|e| e.to_string())?;
        cas_input_handles.push(json!({
            "handle_id": handle.handle_id,
            "byte_len": handle.byte_len,
            "sha256": hex_encode_32(&handle.digest),
        }));
    }
    for (rel_path, blake3) in seeds.outliner_targets {
        ctx.outliner
            .register_target(rel_path, blake3)
            .map_err(|e| e.to_string())?;
    }
    for (slug, body) in seeds.outliner_pages {
        ctx.outliner
            .register_page(slug, body)
            .map_err(|e| e.to_string())?;
    }
    let call = srx_wasm::ExtensionCall {
        extension_id: act.plugin_id.clone(),
        cas_digest: plugin_manifest.wasm_sha256,
        export_name: export_name.to_owned(),
        payload,
        limits: act.effective_limits.clone(),
        pin: plugin_manifest.sigstore_pin,
    };
    let out_bytes = host
        .invoke_v2_ctx(&call, &mut ctx)
        .map_err(|e| e.to_string())?;
    let exec_val: serde_json::Value =
        serde_json::from_slice(&out_bytes).map_err(|e| format!("decode invoke output: {e}"))?;
    let outliner_proposals: Vec<serde_json::Value> = ctx
        .outliner
        .proposals()
        .iter()
        .map(|p| {
            json!({
                "rel_path": p.rel_path,
                "expected_blake3": hex_encode_32(&p.expected_blake3),
                "actual_blake3": hex_encode_32(&p.actual_blake3),
                "patch_utf8": String::from_utf8_lossy(&p.patch_bytes),
            })
        })
        .collect();

    if json_output {
        let payload = json!({
            "ok": true,
            "plugin_id": act.plugin_id,
            "world": act.world.as_str(),
            "export": export_name,
            "sha256": sha256,
            "aot_enabled": host.aot_enabled(),
            "values": exec_val["values"],
            "fuel_used": exec_val["fuel_used"],
            "memory_pages": exec_val["memory_pages"],
            "events_count": ctx.events.len(),
            "ui_slot_patches_count": ctx.ui_slots.len(),
            "outliner_proposals_count": ctx.outliner.proposals().len(),
            "tool_invocations_count": ctx.tool_host.invocations().len(),
            "cas_input_handles": cas_input_handles,
            "events": ctx.events.events(),
            "ui_slot_patches": ctx.ui_slots.patches(),
            "outliner_proposals": outliner_proposals,
            "sigstore_verified": act.sigstore.is_some(),
            "sigstore_signer_id": act.sigstore.as_ref().map(|s| s.signer_id.as_str()),
            "sigstore_rekor_integrated_ns": act.sigstore.as_ref().map(|s| s.rekor_integrated_ns),
            "crl_state": crl_state_str(effective_crl_state),
        });
        let rendered = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "OK: hub wasi plugin invoked id={} export={} values={} fuel_used={} aot_enabled={} sigstore_verified={}",
            sanitize_terminal_text(&act.plugin_id),
            sanitize_terminal_text(export_name),
            exec_val["values"],
            exec_val["fuel_used"],
            host.aot_enabled(),
            act.sigstore.is_some()
        );
    }
    Ok(())
}

fn run_validate_module(path: &str, json_output: bool) -> Result<(), String> {
    if path.is_empty() || is_unsafe_path_str(path) {
        let msg = "invalid or unsafe wasm module path".to_owned();
        if json_output {
            println!(
                "{}",
                json!({ "valid": false, "path": sanitize_terminal_text(path), "error": msg })
            );
        }
        return Err(msg);
    }
    let bytes = match read_portable_wasm_nofollow(Path::new(path)) {
        Ok(b) => b,
        Err(err) => {
            if json_output {
                println!("{}", json!({ "valid": false, "path": path, "error": err }));
            }
            return Err(err);
        }
    };
    let parsed = match srx_wasm::ParsedWasmModule::parse(&bytes) {
        Ok(p) => p,
        Err(err) => {
            let msg = err.to_string();
            if json_output {
                println!("{}", json!({ "valid": false, "path": path, "error": msg }));
            }
            return Err(msg);
        }
    };
    let sha256 = sha256_hex_lower(&bytes);
    let imports: Vec<String> = parsed
        .imports()
        .iter()
        .map(|i| format!("{}::{}", i.module, i.name))
        .collect();
    let exports: Vec<String> = parsed.exports().keys().cloned().collect();
    if json_output {
        println!(
            "{}",
            json!({
                "valid": true,
                "validator": "wasmparser",
                "path": path,
                "size_bytes": bytes.len(),
                "sha256": sha256,
                "imports": imports,
                "exports": exports,
            })
        );
    } else {
        println!(
            "OK: wasm module valid size={} sha256={sha256} imports={} exports={}",
            bytes.len(),
            imports.len(),
            exports.len()
        );
    }
    Ok(())
}

fn run_check_plugin(path: &str, json_output: bool) -> Result<(), String> {
    let bytes = read_portable_wasm_nofollow(Path::new(path))?;
    let parsed = srx_wasm::ParsedWasmModule::parse(&bytes).map_err(|e| e.to_string())?;
    #[cfg(feature = "aot-wasmtime")]
    let aot_verified = {
        let host = srx_wasm::WasmtimeAotHost::new().map_err(|e| e.to_string())?;
        let _ = host
            .compile_portable_wasm_to_cwasm_bytes(&bytes)
            .map_err(|e| e.to_string())?;
        true
    };
    #[cfg(not(feature = "aot-wasmtime"))]
    let aot_verified = false;

    let sha256 = sha256_hex_lower(&bytes);
    let imports: Vec<String> = parsed
        .imports()
        .iter()
        .map(|i| format!("{}::{}", i.module, i.name))
        .collect();
    if json_output {
        let payload = json!({
            "valid": true,
            "path": path,
            "size_bytes": bytes.len(),
            "sha256": sha256,
            "import_count": imports.len(),
            "imports": imports,
            "aot_verified": aot_verified,
        });
        let rendered = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        println!("{rendered}");
    } else {
        println!(
            "OK: portable wasm valid size={} sha256={sha256} imports={} aot_verified={aot_verified}",
            bytes.len(),
            imports.len()
        );
    }
    Ok(())
}

fn decode_exact_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let (msg, rest): (T, &[u8]) =
        postcard::take_from_bytes(bytes).map_err(|e| format!("postcard decode error: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing bytes in worker frame payload".to_owned());
    }
    Ok(msg)
}

fn validate_worker_hdr(
    hdr: &srx_proto::FrameHeader,
    expected_kind: u16,
    actual_kind: u16,
) -> Result<(), String> {
    if hdr.plane != SocketPlane::Worker {
        return Err(format!("unexpected frame plane: {:?}", hdr.plane));
    }
    let allow_large = expected_kind == CMD_PTC_WORKER_RESUME;
    if allow_large {
        if hdr.payload_len as usize > MAX_FRAME_BYTES {
            return Err(format!(
                "worker resume frame payload {} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})",
                hdr.payload_len
            ));
        }
    } else {
        if hdr.flags.contains(FrameFlags::WORKER_LARGE_INLINE) {
            return Err("WORKER_LARGE_INLINE is forbidden on PTC worker pipe".to_owned());
        }
        if hdr.payload_len as usize > INLINE_PAYLOAD_CAP {
            return Err(format!(
                "worker frame payload {} exceeds INLINE_PAYLOAD_CAP ({INLINE_PAYLOAD_CAP})",
                hdr.payload_len
            ));
        }
    }
    if actual_kind != expected_kind {
        return Err(format!(
            "unexpected opcode 0x{actual_kind:04x}, expected 0x{expected_kind:04x}"
        ));
    }
    Ok(())
}

const PTC_REPLY_CHANNEL_CAP: usize = 4;
const MAX_PTC_CANCEL_REASON_BYTES: usize = 256;

fn is_control_or_bidi(ch: char) -> bool {
    srx_proto::is_invisible_or_control(ch)
}

fn sanitize_cancel_reason(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if is_control_or_bidi(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_PTC_CANCEL_REASON_BYTES {
            break;
        }
        out.push(ch);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "cancelled".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn validate_ptc_worker_start(start: &PtcWorkerStart) -> Result<(), String> {
    start.limits.validate().map_err(|e| e.to_string())?;
    if start.script_utf8.is_empty() {
        return Err("PTC script_utf8 is empty".to_owned());
    }
    if start.script_utf8.len() > PTC_MAX_SCRIPT_BYTES {
        return Err("PTC script_utf8 exceeds PTC_MAX_SCRIPT_BYTES".to_owned());
    }
    if start.allowed_tool_names.len() > MAX_PTC_DECLARED_CAPABILITIES {
        return Err(format!(
            "allowed_tool_names count {} exceeds MAX_PTC_DECLARED_CAPABILITIES ({MAX_PTC_DECLARED_CAPABILITIES})",
            start.allowed_tool_names.len()
        ));
    }
    for name in &start.allowed_tool_names {
        if name.is_empty()
            || name.len() > MAX_PTC_CAPABILITY_NAME_BYTES
            || name
                .chars()
                .any(|c| c.is_whitespace() || is_control_or_bidi(c))
        {
            return Err("invalid capability name in allowed_tool_names".to_owned());
        }
    }
    Ok(())
}

enum WorkerReply {
    Batch(PtcWorkerBatchRep),
    Suspend,
    Err(String),
}

struct PipeEffectHost {
    writer: File,
    send_seq: u64,
    replies: Receiver<WorkerReply>,
    cancel: Arc<AtomicBool>,
    cancel_reason: Arc<Mutex<Option<String>>>,
    per_call_timeout: Duration,
}

impl PtcEffectHost for PipeEffectHost {
    fn dispatch_batch(
        &mut self,
        req: PtcWorkerBatchReq,
    ) -> Result<PtcWorkerBatchRep, PtcHostError> {
        let body_bytes =
            postcard::to_allocvec(&req).map_err(|e| PtcHostError::Protocol(e.to_string()))?;
        if body_bytes.len() > INLINE_PAYLOAD_CAP {
            return Err(PtcHostError::Protocol(
                "batch request exceeds INLINE_PAYLOAD_CAP".to_owned(),
            ));
        }
        let env = RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_PTC_WORKER_BATCH_REQ,
            body_bytes,
            ext_bytes: Vec::new(),
        };
        let seq = self.send_seq;
        self.send_seq = self.send_seq.saturating_add(1);
        write_wire_frame(
            &mut self.writer,
            SocketPlane::Worker,
            FrameFlags::empty(),
            seq,
            &env,
            false,
        )
        .map_err(|e| PtcHostError::Transport(e.to_string()))?;

        let deadline = Instant::now() + self.per_call_timeout;
        loop {
            if self.cancel.load(Ordering::Acquire) {
                let reason = self
                    .cancel_reason
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| "cancelled".to_owned());
                return Err(PtcHostError::Cancelled(reason));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(PtcHostError::Transport(
                    "per_host_call_timeout exceeded waiting for srxd".to_owned(),
                ));
            }
            let wait = remaining.min(Duration::from_millis(20));
            match self.replies.recv_timeout(wait) {
                Ok(WorkerReply::Batch(rep)) => {
                    if rep.exec_id != req.exec_id || rep.batch_id != req.batch_id {
                        return Err(PtcHostError::Protocol(
                            "batch reply exec_id/batch_id mismatch".to_owned(),
                        ));
                    }
                    return Ok(rep);
                }
                Ok(WorkerReply::Suspend) => return Err(PtcHostError::SuspendRequested),
                Ok(WorkerReply::Err(err)) => return Err(PtcHostError::Protocol(err)),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    if self.cancel.load(Ordering::Acquire) {
                        let reason = self
                            .cancel_reason
                            .lock()
                            .ok()
                            .and_then(|g| g.clone())
                            .unwrap_or_else(|| "cancelled".to_owned());
                        return Err(PtcHostError::Cancelled(reason));
                    }
                    return Err(PtcHostError::Transport(
                        "srxd worker pipe disconnected".to_owned(),
                    ));
                }
            }
        }
    }
}

fn encode_done_within_cap(mut done: PtcWorkerDone) -> Result<Vec<u8>, String> {
    let mut body = postcard::to_allocvec(&done).map_err(|e| e.to_string())?;
    if body.len() <= INLINE_PAYLOAD_CAP {
        return Ok(body);
    }
    // Trim auxiliary log buffer first, then call summaries, while preserving terminal outcome.
    done.log_utf8.clear();
    body = postcard::to_allocvec(&done).map_err(|e| e.to_string())?;
    if body.len() <= INLINE_PAYLOAD_CAP {
        return Ok(body);
    }
    done.completed_calls.clear();
    body = postcard::to_allocvec(&done).map_err(|e| e.to_string())?;
    if body.len() <= INLINE_PAYLOAD_CAP {
        return Ok(body);
    }
    Err("CMD_PTC_WORKER_DONE exceeds INLINE_PAYLOAD_CAP".to_owned())
}

fn exit_code_for_outcome(outcome: &PtcScriptOutcome) -> i32 {
    match outcome {
        PtcScriptOutcome::Completed { .. }
        | PtcScriptOutcome::Cancelled { .. }
        | PtcScriptOutcome::Suspended { .. } => 0,
        PtcScriptOutcome::BudgetExceeded { .. } => 4,
        PtcScriptOutcome::PolicyBlocked { .. } => 3,
        PtcScriptOutcome::Failed { diagnostic } => match diagnostic.code {
            PtcDiagCode::E004MutationForbidden
            | PtcDiagCode::E005MixedPromiseAll
            | PtcDiagCode::E006UndeclaredCapability
            | PtcDiagCode::E009PolicyBlocked
            | PtcDiagCode::E010TaintViolation => 3,
            PtcDiagCode::E008BudgetExceeded => 4,
            _ => 0,
        },
    }
}

fn run_worker_ptc(fd_str: &str, is_resume: bool) -> Result<i32, String> {
    let raw_fd = fd_str
        .parse::<u64>()
        .map_err(|e| format!("invalid --worker-fd '{fd_str}': {e}"))?;
    let owned = adopt_inherited_worker_fd(raw_fd).map_err(|e| e.to_string())?;
    let mut reader = File::from(owned);
    let writer = reader
        .try_clone()
        .map_err(|e| format!("clone worker IPC handle: {e}"))?;

    let mut recv_seq = StreamSeqTracker::new();
    let (hdr, env) = read_wire_frame(&mut reader, false, &mut recv_seq)
        .map_err(|e| format!("read PTC worker start frame failed: {e}"))?;

    let (start, resume_payload) = if is_resume {
        validate_worker_hdr(&hdr, CMD_PTC_WORKER_RESUME, env.kind)?;
        let resume_start: PtcWorkerResumeStart = decode_exact_postcard(&env.body_bytes)?;
        if resume_start.checkpoint_bytes.is_empty()
            || resume_start.checkpoint_bytes.len() > PTC_MAX_CHECKPOINT_BYTES
        {
            return Err("resume checkpoint_bytes length out of bounds".to_owned());
        }
        let start = PtcWorkerStart {
            exec_id: resume_start.exec_id,
            script_utf8: resume_start.script_utf8,
            is_codemode_plan_json: resume_start.is_codemode_plan_json,
            limits: resume_start.limits,
            allowed_tool_names: resume_start.allowed_tool_names,
        };
        (
            start,
            Some((
                resume_start.checkpoint_bytes,
                resume_start.resolved_batch_rep,
            )),
        )
    } else {
        validate_worker_hdr(&hdr, CMD_PTC_WORKER_START, env.kind)?;
        let start: PtcWorkerStart = decode_exact_postcard(&env.body_bytes)?;
        (start, None)
    };
    validate_ptc_worker_start(&start)?;
    let script_str = std::str::from_utf8(&start.script_utf8)
        .map_err(|e| format!("script_utf8 is not valid UTF-8: {e}"))?
        .to_owned();

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let (rep_tx, rep_rx) = mpsc::sync_channel(PTC_REPLY_CHANNEL_CAP);

    let reader_cancel = Arc::clone(&cancel);
    let reader_reason = Arc::clone(&cancel_reason);
    let expected_exec_id = start.exec_id;
    let _reader_thread = thread::spawn(move || {
        loop {
            let (hdr, env) = match read_wire_frame(&mut reader, false, &mut recv_seq) {
                Ok(frame) => frame,
                Err(e) => {
                    let _ =
                        rep_tx.try_send(WorkerReply::Err(format!("worker pipe read error: {e}")));
                    if let Ok(mut g) = reader_reason.lock()
                        && g.is_none()
                    {
                        *g = Some("worker pipe read error".to_owned());
                    }
                    reader_cancel.store(true, Ordering::Release);
                    break;
                }
            };
            if hdr.plane != SocketPlane::Worker
                || hdr.flags.contains(FrameFlags::WORKER_LARGE_INLINE)
                || hdr.payload_len as usize > INLINE_PAYLOAD_CAP
            {
                let _ = rep_tx.try_send(WorkerReply::Err(
                    "invalid worker frame header from srxd".to_owned(),
                ));
                reader_cancel.store(true, Ordering::Release);
                break;
            }
            match env.kind {
                CMD_PTC_WORKER_BATCH_REP => {
                    match decode_exact_postcard::<PtcWorkerBatchRep>(&env.body_bytes) {
                        Ok(rep) => {
                            if rep_tx.try_send(WorkerReply::Batch(rep)).is_err() {
                                if let Ok(mut g) = reader_reason.lock()
                                    && g.is_none()
                                {
                                    *g = Some("reply queue overflow or closed".to_owned());
                                }
                                reader_cancel.store(true, Ordering::Release);
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = rep_tx.try_send(WorkerReply::Err(e));
                            reader_cancel.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
                CMD_PTC_WORKER_SUSPEND => {
                    match decode_exact_postcard::<PtcWorkerSuspend>(&env.body_bytes) {
                        Ok(s) if s.exec_id == expected_exec_id => {
                            let _ = rep_tx.try_send(WorkerReply::Suspend);
                        }
                        Ok(_) => {
                            let _ = rep_tx.try_send(WorkerReply::Err(
                                "CMD_PTC_WORKER_SUSPEND exec_id mismatch".to_owned(),
                            ));
                            reader_cancel.store(true, Ordering::Release);
                        }
                        Err(e) => {
                            let _ = rep_tx.try_send(WorkerReply::Err(e));
                            reader_cancel.store(true, Ordering::Release);
                        }
                    }
                    break;
                }
                CMD_PTC_WORKER_CANCEL => {
                    match decode_exact_postcard::<PtcWorkerCancel>(&env.body_bytes) {
                        Ok(c) if c.exec_id == expected_exec_id => {
                            if let Ok(mut g) = reader_reason.lock() {
                                *g = Some(sanitize_cancel_reason(&c.reason));
                            }
                            reader_cancel.store(true, Ordering::Release);
                        }
                        Ok(_) => {
                            let _ = rep_tx.try_send(WorkerReply::Err(
                                "CMD_PTC_WORKER_CANCEL exec_id mismatch".to_owned(),
                            ));
                            if let Ok(mut g) = reader_reason.lock() {
                                *g = Some("protocol error: cancel exec_id mismatch".to_owned());
                            }
                            reader_cancel.store(true, Ordering::Release);
                        }
                        Err(e) => {
                            let _ = rep_tx.try_send(WorkerReply::Err(e));
                            if let Ok(mut g) = reader_reason.lock() {
                                *g = Some("protocol error: malformed cancel frame".to_owned());
                            }
                            reader_cancel.store(true, Ordering::Release);
                        }
                    }
                    break;
                }
                other => {
                    let _ = rep_tx.try_send(WorkerReply::Err(format!(
                        "unexpected worker opcode 0x{other:04x}"
                    )));
                    reader_cancel.store(true, Ordering::Release);
                    break;
                }
            }
        }
    });

    let per_call_timeout = Duration::from_millis(start.limits.per_host_call_timeout_ms);
    let mut host = PipeEffectHost {
        writer,
        send_seq: 0,
        replies: rep_rx,
        cancel: Arc::clone(&cancel),
        cancel_reason: Arc::clone(&cancel_reason),
        per_call_timeout,
    };

    let allowed = if start.allowed_tool_names.is_empty() {
        None
    } else {
        Some(start.allowed_tool_names.as_slice())
    };
    let result = match resume_payload {
        Some((ckpt_bytes, resolved_rep)) => PtcVmRunner::resume_script_v2(
            start.exec_id,
            &script_str,
            start.is_codemode_plan_json,
            &start.limits,
            allowed,
            &ckpt_bytes,
            resolved_rep,
            &mut host,
            cancel,
            Some(cancel_reason),
        ),
        None => PtcVmRunner::run_script_v2(
            start.exec_id,
            &script_str,
            start.is_codemode_plan_json,
            &start.limits,
            allowed,
            &mut host,
            cancel,
            Some(cancel_reason),
        ),
    };
    match result {
        srx_wasm::ptc::PtcV2Step::Done(done) => {
            let exit_code = exit_code_for_outcome(&done.outcome);
            let body_bytes = encode_done_within_cap(done)?;
            let env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: CMD_PTC_WORKER_DONE,
                body_bytes,
                ext_bytes: Vec::new(),
            };
            write_wire_frame(
                &mut host.writer,
                SocketPlane::Worker,
                FrameFlags::empty(),
                host.send_seq,
                &env,
                false,
            )
            .map_err(|e| format!("write CMD_PTC_WORKER_DONE failed: {e}"))?;
            Ok(exit_code)
        }
        srx_wasm::ptc::PtcV2Step::Suspended(ckpt) => {
            let body_bytes = postcard::to_allocvec(&ckpt).map_err(|e| e.to_string())?;
            if body_bytes.len() > MAX_FRAME_BYTES {
                return Err("CMD_PTC_WORKER_CHECKPOINT exceeds MAX_FRAME_BYTES".to_owned());
            }
            let flags = if body_bytes.len() > INLINE_PAYLOAD_CAP {
                FrameFlags::WORKER_LARGE_INLINE
            } else {
                FrameFlags::empty()
            };
            let env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: CMD_PTC_WORKER_CHECKPOINT,
                body_bytes,
                ext_bytes: Vec::new(),
            };
            write_wire_frame(
                &mut host.writer,
                SocketPlane::Worker,
                flags,
                host.send_seq,
                &env,
                false,
            )
            .map_err(|e| format!("write CMD_PTC_WORKER_CHECKPOINT failed: {e}"))?;
            Ok(0)
        }
    }
}

fn run_wasi_check() -> Result<serde_json::Value, String> {
    use srx_wit::{
        WasiPluginWorldKind, WasiWorldVersion, classify_wasi_interface_version,
        negotiate_wasi_world_version,
    };
    let v3 = classify_wasi_interface_version("wasi:clocks/monotonic-clock@0.3.0")
        .map_err(|e| e.to_string())?;
    if v3 != WasiWorldVersion::Preview3 {
        return Err("expected Preview3 for monotonic-clock@0.3.0".to_owned());
    }
    let v2 = classify_wasi_interface_version("wasi:clocks/monotonic-clock@0.2.3")
        .map_err(|e| e.to_string())?;
    if v2 != WasiWorldVersion::Preview2 {
        return Err("expected Preview2 for monotonic-clock@0.2.3".to_owned());
    }
    if classify_wasi_interface_version("wasi:filesystem/types@0.3.0").is_ok() {
        return Err("expected ambient wasi:filesystem/types@0.3.0 to be denied".to_owned());
    }
    let negotiated =
        negotiate_wasi_world_version(&[WasiWorldVersion::Preview2, WasiWorldVersion::Preview3])
            .map_err(|e| e.to_string())?;
    if negotiated != WasiWorldVersion::Preview3 {
        return Err("expected Preview3 to be preferred over Preview2".to_owned());
    }
    let world =
        WasiPluginWorldKind::parse("sharbh:core/tool-provider@2.0.0").map_err(|e| e.to_string())?;
    if !world
        .allowed_interfaces()
        .contains(&"wasi:clocks/monotonic-clock@0.3.0")
    {
        return Err("tool-provider world missing monotonic-clock@0.3.0".to_owned());
    }
    Ok(json!({
        "status": "ok",
        "preferred": "preview3",
        "preview2_fallback": "supported",
        "ambient_denied": true,
        "world": world.as_str(),
    }))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match arg_refs.as_slice() {
        ["--self-test"] => match run_self_test() {
            Ok(()) => println!("OK: srx-wasm self-test passed"),
            Err(err) => {
                eprintln!("ERROR: {err}");
                std::process::exit(1);
            }
        },
        ["--self-test", "--json"] | ["--json", "--self-test"] => match run_self_test() {
            Ok(()) => {
                println!(
                    "{}",
                    json!({
                        "self_test_ok": true,
                        "engine": "srx-wasm",
                        "controls": ["SRX-ASSURE-07"],
                    })
                );
            }
            Err(err) => {
                println!(
                    "{}",
                    json!({
                        "self_test_ok": false,
                        "engine": "srx-wasm",
                        "controls": ["SRX-ASSURE-07"],
                        "error": err,
                    })
                );
                std::process::exit(1);
            }
        },
        ["--validate-module", path] => {
            if let Err(err) = run_validate_module(path, false) {
                eprintln!("ERROR: {}", sanitize_terminal_text(&err));
                std::process::exit(1);
            }
        }
        ["--validate-module", path, "--json"] | ["--json", "--validate-module", path] => {
            if run_validate_module(path, true).is_err() {
                std::process::exit(1);
            }
        }
        ["--ptc-demo-json"] => match run_self_test() {
            Ok(()) => {
                let out = json!({
                    "schema": "sharbh.proof-lab/v1",
                    "lab": "ptc",
                    "status": "LocalLive",
                    "engine": "srx-wasm",
                    "provenance": "Local Engine · Lab Fixture",
                    "wit_version": "sharbh:core@1.0.0",
                    "self_test_ok": true,
                    "passed": true,
                });
                println!("{out}");
            }
            Err(err) => {
                let out = json!({
                    "schema": "sharbh.proof-lab/v1",
                    "lab": "ptc",
                    "status": "Blocked_MissingPrereq",
                    "engine": "srx-wasm",
                    "provenance": "Local Engine · Self-Test Failed",
                    "wit_version": "sharbh:core@1.0.0",
                    "self_test_ok": false,
                    "reason": err,
                    "passed": false,
                });
                println!("{out}");
                std::process::exit(1);
            }
        },
        ["--wit"] => {
            print!("{SHARBH_CORE_WIT}");
        }
        ["--wit-v2"] => {
            print!("{}", srx_wit::SHARBH_CORE_V2_WIT);
        }
        ["wasi-check"] => match run_wasi_check() {
            Ok(_) => {
                println!("srx-wasm wasi-check: status=ok preferred=preview3 ambient_denied=true")
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                std::process::exit(1);
            }
        },
        ["wasi-check", "--json"] | ["--json", "wasi-check"] => match run_wasi_check() {
            Ok(val) => println!("{val}"),
            Err(err) => {
                println!(
                    "{}",
                    json!({
                        "status": "fail",
                        "error": err,
                    })
                );
                std::process::exit(1);
            }
        },
        ["--check-plugin", path] => {
            if let Err(err) = run_check_plugin(path, false) {
                eprintln!("ERROR: {err}");
                std::process::exit(1);
            }
        }
        ["--check-plugin", path, "--json"] | ["--json", "--check-plugin", path] => {
            if let Err(err) = run_check_plugin(path, true) {
                eprintln!("ERROR: {err}");
                std::process::exit(1);
            }
        }
        ["--json", "--verify-hub-plugin", path] => {
            if let Err(err) = run_verify_hub_plugin(path, false, true) {
                eprintln!("ERROR: {err}");
                std::process::exit(1);
            }
        }
        ["--verify-hub-plugin", rest @ ..] => {
            let parsed = match parse_verify_hub_plugin_args(rest) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    eprintln!(
                        "Usage: srx-wasm <--self-test|--wit|--wit-v2|--check-plugin <path> [--json]|--verify-hub-plugin <spec.json> [--require-sigstore] [--json]|--invoke-hub-plugin <spec.json> --export <name> [--args-json <json>] [--cwasm-cache-dir <dir>] [--require-sigstore] [--json]|--worker-ptc [--resume] --worker-fd <fd>>"
                    );
                    std::process::exit(2);
                }
            };
            if let Err(err) = run_verify_hub_plugin(
                parsed.spec_path,
                parsed.require_sigstore,
                parsed.json_output,
            ) {
                eprintln!("ERROR: {err}");
                std::process::exit(1);
            }
        }
        ["--invoke-hub-plugin", rest @ ..] => {
            let parsed = match parse_invoke_hub_plugin_args(rest) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    eprintln!(
                        "Usage: srx-wasm <--self-test|--wit|--wit-v2|--check-plugin <path> [--json]|--verify-hub-plugin <spec.json> [--require-sigstore] [--json]|--invoke-hub-plugin <spec.json> --export <name> [--args-json <json>] [--cwasm-cache-dir <dir>] [--require-sigstore] [--json]|--worker-ptc [--resume] --worker-fd <fd>>"
                    );
                    std::process::exit(2);
                }
            };
            if let Err(err) = run_invoke_hub_plugin(
                parsed.spec_path,
                parsed.export_name,
                parsed.args_json,
                parsed.cwasm_cache_dir,
                parsed.require_sigstore,
                parsed.json_output,
            ) {
                eprintln!("ERROR: {err}");
                std::process::exit(1);
            }
        }
        ["--eval-v1", rest @ ..] => {
            let parsed = match parse_eval_v1_args(rest) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    eprintln!(
                        "Usage: srx-wasm <--self-test|--wit|--wit-v2|--check-plugin <path> [--json]|--verify-hub-plugin <spec.json> [--require-sigstore] [--json]|--invoke-hub-plugin <spec.json> --export <name> [--args-json <json>] [--cwasm-cache-dir <dir>] [--require-sigstore] [--json]|--eval-v1 <wasm> --input <path> [--fuel <u64>] [--max-mem-bytes <u64>] [--json]|--worker-ptc [--resume] --worker-fd <fd>>"
                    );
                    std::process::exit(2);
                }
            };
            match run_eval_v1_cli(&parsed) {
                Ok(true) => {}
                Ok(false) => std::process::exit(1),
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    std::process::exit(1);
                }
            }
        }
        ["--worker-ptc", "--worker-fd", fd] | ["--worker-fd", fd, "--worker-ptc"] => {
            match run_worker_ptc(fd, false) {
                Ok(code) => std::process::exit(code),
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    std::process::exit(2);
                }
            }
        }
        ["--worker-ptc", "--resume", "--worker-fd", fd]
        | ["--worker-ptc", "--worker-fd", fd, "--resume"]
        | ["--worker-fd", fd, "--worker-ptc", "--resume"] => match run_worker_ptc(fd, true) {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                eprintln!("ERROR: {err}");
                std::process::exit(2);
            }
        },
        _ => {
            eprintln!(
                "Usage: srx-wasm <--self-test|--wit|--wit-v2|--check-plugin <path> [--json]|--verify-hub-plugin <spec.json> [--require-sigstore] [--json]|--invoke-hub-plugin <spec.json> --export <name> [--args-json <json>] [--cwasm-cache-dir <dir>] [--require-sigstore] [--json]|--eval-v1 <wasm> --input <path> [--fuel <u64>] [--max-mem-bytes <u64>] [--json]|--worker-ptc [--resume] --worker-fd <fd>>"
            );
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{asm_fixture, read_portable_wasm_nofollow};
    use std::fs;
    use std::path::Path;

    #[test]
    fn read_portable_wasm_hardening_checks() -> Result<(), Box<dyn std::error::Error>> {
        let base =
            std::env::temp_dir().join(format!("srx-wasm-main-harden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;

        // Valid portable WASM module succeeds.
        let valid = base.join("add.wasm");
        let add_bytes = asm_fixture::add_module();
        fs::write(&valid, &add_bytes)?;
        assert_eq!(read_portable_wasm_nofollow(&valid)?, add_bytes);

        // Unsafe paths rejected.
        for bad in [
            "",
            "/tmp/a\nb.wasm",
            "/tmp/a\u{202E}b.wasm",
            "/tmp/a\u{E0061}b.wasm",
            " /tmp/a.wasm",
            "/tmp/a.wasm ",
            "/tmp/../escape.wasm",
        ] {
            assert!(read_portable_wasm_nofollow(Path::new(bad)).is_err());
        }

        // Disguised native binaries fail fast with precompiled/rejected message.
        for (name, hdr) in [
            ("elf.wasm", b"\x7fELF\x02\x01\x01\x00".as_slice()),
            (
                "macho64.wasm",
                b"\xCF\xFA\xED\xFE\x00\x00\x00\x00".as_slice(),
            ),
            ("fat.wasm", b"\xBE\xBA\xFE\xCA\x00\x00\x00\x00".as_slice()),
            ("pe.wasm", b"MZ\x90\x00\x03\x00\x00\x00".as_slice()),
        ] {
            let p = base.join(name);
            fs::write(&p, hdr)?;
            let err = read_portable_wasm_nofollow(&p).err().unwrap_or_default();
            assert!(
                err.contains("precompiled") && err.contains("rejected"),
                "{name}: {err}"
            );
        }

        // Short file and directory rejected.
        let short = base.join("short.wasm");
        fs::write(&short, b"\x00asm")?;
        assert!(read_portable_wasm_nofollow(&short).is_err());
        assert!(read_portable_wasm_nofollow(&base).is_err());

        #[cfg(unix)]
        {
            let link = base.join("link.wasm");
            std::os::unix::fs::symlink(&valid, &link)?;
            let err = read_portable_wasm_nofollow(&link).err().unwrap_or_default();
            assert!(err.contains("symlink"), "unexpected symlink err: {err}");

            let real_nested = base.join("real").join("nested");
            fs::create_dir_all(&real_nested)?;
            let nested_wasm = real_nested.join("mod.wasm");
            fs::write(&nested_wasm, &add_bytes)?;
            let sym_dir = base.join("sym");
            std::os::unix::fs::symlink(base.join("real"), &sym_dir)?;
            let via_sym = sym_dir.join("nested").join("mod.wasm");
            assert!(read_portable_wasm_nofollow(&nested_wasm).is_ok());
            assert!(read_portable_wasm_nofollow(&via_sym).is_err());
            assert!(super::read_regular_file_nofollow(&via_sym, 1024, "test").is_err());
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn ptc_worker_start_and_cancel_reason_hardening() {
        use super::{
            MAX_PTC_CANCEL_REASON_BYTES, MAX_PTC_CAPABILITY_NAME_BYTES,
            MAX_PTC_DECLARED_CAPABILITIES, PTC_MAX_SCRIPT_BYTES, PtcWorkerStart,
            sanitize_cancel_reason, validate_ptc_worker_start,
        };
        use srx_proto::ptc::PtcScriptLimits;

        let valid = PtcWorkerStart {
            exec_id: 42,
            script_utf8: b"return 1;".to_vec(),
            is_codemode_plan_json: false,
            limits: PtcScriptLimits::default(),
            allowed_tool_names: vec!["fs.read".to_owned(), "git_status".to_owned()],
        };
        assert!(validate_ptc_worker_start(&valid).is_ok());

        let empty_script = PtcWorkerStart {
            script_utf8: Vec::new(),
            ..valid.clone()
        };
        assert!(validate_ptc_worker_start(&empty_script).is_err());

        let huge_script = PtcWorkerStart {
            script_utf8: vec![b'a'; PTC_MAX_SCRIPT_BYTES + 1],
            ..valid.clone()
        };
        assert!(validate_ptc_worker_start(&huge_script).is_err());

        let too_many_caps = PtcWorkerStart {
            allowed_tool_names: (0..=MAX_PTC_DECLARED_CAPABILITIES)
                .map(|i| format!("t{i}"))
                .collect(),
            ..valid.clone()
        };
        assert!(validate_ptc_worker_start(&too_many_caps).is_err());

        for bad_cap in [
            "".to_owned(),
            "a".repeat(MAX_PTC_CAPABILITY_NAME_BYTES + 1),
            "bad cap".to_owned(),
            "bad\ncap".to_owned(),
            "bad\u{202E}cap".to_owned(),
            "bad\u{E0061}cap".to_owned(),
        ] {
            let s = PtcWorkerStart {
                allowed_tool_names: vec![bad_cap],
                ..valid.clone()
            };
            assert!(validate_ptc_worker_start(&s).is_err());
        }

        let cleaned = sanitize_cancel_reason("  stop\n\u{202E}\u{E0061}now  ");
        assert_eq!(cleaned, "stopnow");
        assert_eq!(
            sanitize_cancel_reason(" \t\r\n\u{202E}\u{FEFF} "),
            "cancelled"
        );
        let long_raw = "é".repeat(MAX_PTC_CANCEL_REASON_BYTES);
        let truncated = sanitize_cancel_reason(&long_raw);
        assert!(truncated.len() <= MAX_PTC_CANCEL_REASON_BYTES);
        assert!(!truncated.is_empty());
    }

    #[test]
    fn invoke_hub_plugin_args_cache_dir_and_invisible_char_hardening() {
        use super::{
            is_unsafe_path_str, parse_invoke_hub_plugin_args, parse_verify_hub_plugin_args,
            validate_cwasm_cache_dir,
        };
        for bad in ["/tmp/a\u{2028}b", "/tmp/a\u{3164}b", "/tmp/a\u{FFF9}b"] {
            assert!(is_unsafe_path_str(bad), "expected unsafe: {bad:?}");
        }
        assert!(parse_verify_hub_plugin_args(&[]).is_err());
        assert!(parse_verify_hub_plugin_args(&["--evil"]).is_err());
        assert!(parse_verify_hub_plugin_args(&["spec.json", "--unknown"]).is_err());
        assert!(
            parse_verify_hub_plugin_args(&[
                "spec.json",
                "--require-sigstore",
                "--require-sigstore"
            ])
            .is_err()
        );
        assert!(parse_verify_hub_plugin_args(&["spec.json", "--json", "--json"]).is_err());
        let vp = parse_verify_hub_plugin_args(&["spec.json", "--json", "--require-sigstore"])
            .unwrap_or_else(|e| panic!("valid verify args: {e}"));
        assert_eq!(vp.spec_path, "spec.json");
        assert!(vp.require_sigstore);
        assert!(vp.json_output);

        assert!(parse_invoke_hub_plugin_args(&["--evil", "--export", "run"]).is_err());
        assert!(
            parse_invoke_hub_plugin_args(&["spec.json", "--export", "run", "--json", "--json"])
                .is_err()
        );
        assert!(
            parse_invoke_hub_plugin_args(&[
                "spec.json",
                "--export",
                "run",
                "--require-sigstore",
                "--require-sigstore",
            ])
            .is_err()
        );
        let ip = parse_invoke_hub_plugin_args(&[
            "spec.json",
            "--export",
            "run",
            "--require-sigstore",
            "--json",
        ])
        .unwrap_or_else(|e| panic!("valid invoke args: {e}"));
        assert!(ip.require_sigstore);
        assert!(ip.json_output);
        assert!(parse_invoke_hub_plugin_args(&["spec.json", "--export", "bad name"]).is_err());
        assert!(validate_cwasm_cache_dir(Path::new("/tmp/../cache")).is_err());
        assert!(validate_cwasm_cache_dir(Path::new(" /tmp/cache")).is_err());
        assert!(validate_cwasm_cache_dir(Path::new("/tmp/a\u{3164}b")).is_err());
        #[cfg(unix)]
        {
            let base =
                std::env::temp_dir().join(format!("srx-wasm-cwasm-h-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let real = base.join("real");
            let link = base.join("link");
            fs::create_dir_all(&real).unwrap_or_else(|e| panic!("mkdir: {e}"));
            std::os::unix::fs::symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(validate_cwasm_cache_dir(&real).is_ok());
            assert!(validate_cwasm_cache_dir(&link).is_err());
            let real_nested = real.join("nested");
            fs::create_dir_all(&real_nested).unwrap_or_else(|e| panic!("mkdir nested: {e}"));
            assert!(validate_cwasm_cache_dir(&real_nested).is_ok());
            assert!(validate_cwasm_cache_dir(&link.join("nested")).is_err());
            let _ = fs::remove_dir_all(&base);
        }
        assert!(super::decode_hex_32(&format!(" {} ", "ab".repeat(32))).is_err());
        assert!(super::decode_hex_32(&"ab".repeat(32)).is_ok());
        assert!(parse_verify_hub_plugin_args(&[" spec.json"]).is_err());
        assert!(parse_invoke_hub_plugin_args(&[" spec.json", "--export", "run"]).is_err());
    }

    #[test]
    fn adr0034_wasm_cancel_guard_rejects_fillers_and_c1_controls() {
        for ch in [
            '\u{0085}',
            '\u{009B}',
            '\u{180E}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                super::is_control_or_bidi(ch),
                "wasm guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!super::is_control_or_bidi('a'));
        assert_eq!(
            super::sanitize_cancel_reason("stop\u{3164}\u{202E}\u{E0061}now"),
            "stopnow"
        );
    }

    #[test]
    fn wasi_check_negotiates_preview3_and_denies_ambient() -> Result<(), String> {
        let val = super::run_wasi_check()?;
        assert_eq!(val["status"], "ok");
        assert_eq!(val["preferred"], "preview3");
        assert_eq!(val["ambient_denied"], true);
        Ok(())
    }
}
