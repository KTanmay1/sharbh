//! CLI handlers for `srx evolution` (`RFC-H3`, `0x0BE4..=0x0BE9`).

use clap::Subcommand;
#[cfg(unix)]
use srx_proto::{
    EXT_CAP_EVOLUTION_V1, EvolutionCandidateListReqV1, EvolutionCandidateListRespV1,
    EvolutionCandidatePromoteReqV1, EvolutionCandidatePromoteRespV1, EvolutionCandidateState,
    EvolutionFreezeReqV1, EvolutionFreezeRespV1, LoraAdapterListReqV1, LoraAdapterListRespV1,
    LoraAdapterPromoteReqV1, LoraAdapterPromoteRespV1, LoraAdapterState, LoraJobSpecV1,
    LoraJobSubmitRespV1, LoraWeightTransport, SocketPlane, TrustRank, rpc_kind,
};
use std::path::PathBuf;

/// Subcommands for `srx evolution`.
#[derive(Debug, Clone, Subcommand)]
pub enum EvolutionAction {
    /// Submit an off-box `>= 64 GiB` GPU LoRA training job.
    LoraSubmit {
        #[arg(long)]
        adapter_id: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        base_model_sha256: String,
        #[arg(long)]
        weights_blake3: String,
        #[arg(long)]
        training_manifest_blake3: String,
        #[arg(long, default_value_t = 64)]
        min_host_vram_gib: u32,
        #[arg(long, default_value = "mtls")]
        transport: String,
        #[arg(long)]
        airgap_local: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List `lora_adapters` rows and `'evolution:global'` freeze state.
    LoraList {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 64)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Promote a canary-clean, `>= +5 pp` LoRA adapter with human receipt.
    LoraPromote {
        adapter_id: String,
        #[arg(long)]
        receipt_blake3: String,
        #[arg(long, default_value_t = 64)]
        canaries_tested: u32,
        #[arg(long, default_value_t = 0)]
        leaks_found: u32,
        #[arg(long)]
        eval_pass3_delta_bp: i32,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List `evolution_candidates` rows.
    List {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 64)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Promote a verified evolution candidate with intact `Zone 0/1` hash.
    Promote {
        candidate_id: String,
        #[arg(long)]
        expected_zone01_hash_sha256: String,
        #[arg(long)]
        has_cedar_smt_proof: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Freeze or unfreeze `'evolution:global'` on `Lane::Control`.
    Freeze {
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[cfg(unix)]
fn parse_hex_exact<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], String> {
    let clean = raw.trim().replace('-', "");
    let expected = N * 2;
    if clean.len() != expected || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be {expected} hex characters"));
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &clean[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|e| format!("invalid {label} hex: {e}"))?;
    }
    Ok(out)
}

#[cfg(unix)]
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Executes a `srx evolution` subcommand.
pub fn cmd_evolution(action: EvolutionAction, global_json: bool) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (action, global_json);
        Err("srx evolution requires Unix domain sockets".to_owned())
    }
    #[cfg(unix)]
    {
        match action {
            EvolutionAction::LoraSubmit {
                adapter_id,
                workspace,
                base_model_sha256,
                weights_blake3,
                training_manifest_blake3,
                min_host_vram_gib,
                transport,
                airgap_local,
                reason,
                state_dir,
                json,
            } => {
                let transport = match transport.as_str() {
                    "mtls" => LoraWeightTransport::MtlsArtifactStore,
                    "oci" => LoraWeightTransport::OciRegistry,
                    "iroh_relay" => LoraWeightTransport::SelfHostedIrohRelay,
                    other => {
                        return Err(format!(
                            "invalid transport '{other}'; expected mtls, oci, or iroh_relay"
                        ));
                    }
                };
                let req = LoraJobSpecV1 {
                    adapter_id: parse_hex_exact::<16>(&adapter_id, "adapter_id")?,
                    workspace_id: parse_hex_exact::<16>(&workspace, "workspace")?,
                    base_model_sha256: parse_hex_exact::<32>(
                        &base_model_sha256,
                        "base_model_sha256",
                    )?,
                    weights_blake3: parse_hex_exact::<32>(&weights_blake3, "weights_blake3")?,
                    training_manifest_blake3: parse_hex_exact::<32>(
                        &training_manifest_blake3,
                        "training_manifest_blake3",
                    )?,
                    min_host_vram_gib,
                    source_min_trust_rank: TrustRank::VerifiedArtifact,
                    airgap_local,
                    transport,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: LoraJobSubmitRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_LORA_JOB_SUBMIT,
                    &req,
                    &[EXT_CAP_EVOLUTION_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "adapter={} state={} audit_seq={}",
                    hex_lower(&resp.adapter.adapter_id),
                    resp.adapter.state.as_str(),
                    resp.audit_event_seq
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            EvolutionAction::LoraList {
                workspace,
                state,
                limit,
                state_dir,
                json,
            } => {
                let workspace_id = workspace
                    .as_deref()
                    .map(|raw| parse_hex_exact::<16>(raw, "workspace"))
                    .transpose()?;
                let state_filter = state
                    .as_deref()
                    .map(LoraAdapterState::parse)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                let req = LoraAdapterListReqV1 {
                    workspace_id,
                    state_filter,
                    limit: Some(limit),
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: LoraAdapterListRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_LORA_ADAPTER_LIST,
                    &req,
                    &[EXT_CAP_EVOLUTION_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "adapters={} total={} frozen={}",
                    resp.items.len(),
                    resp.total_count,
                    resp.frozen
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            EvolutionAction::LoraPromote {
                adapter_id,
                receipt_blake3,
                canaries_tested,
                leaks_found,
                eval_pass3_delta_bp,
                reason,
                state_dir,
                json,
            } => {
                let req = LoraAdapterPromoteReqV1 {
                    adapter_id: parse_hex_exact::<16>(&adapter_id, "adapter_id")?,
                    declassification_receipt_blake3: parse_hex_exact::<32>(
                        &receipt_blake3,
                        "receipt_blake3",
                    )?,
                    canaries_tested,
                    leaks_found,
                    eval_pass3_delta_bp,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: LoraAdapterPromoteRespV1 =
                    crate::client::rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_LORA_ADAPTER_PROMOTE,
                        &req,
                        &[EXT_CAP_EVOLUTION_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "adapter={} state={} audit_seq={}",
                    hex_lower(&resp.adapter.adapter_id),
                    resp.adapter.state.as_str(),
                    resp.audit_event_seq
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            EvolutionAction::List {
                workspace,
                state,
                limit,
                state_dir,
                json,
            } => {
                let workspace_id = workspace
                    .as_deref()
                    .map(|raw| parse_hex_exact::<16>(raw, "workspace"))
                    .transpose()?;
                let state_filter = state
                    .as_deref()
                    .map(EvolutionCandidateState::parse)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                let req = EvolutionCandidateListReqV1 {
                    workspace_id,
                    state_filter,
                    limit: Some(limit),
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: EvolutionCandidateListRespV1 =
                    crate::client::rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_EVOLUTION_CANDIDATE_LIST,
                        &req,
                        &[EXT_CAP_EVOLUTION_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!("candidates={} frozen={}", resp.items.len(), resp.frozen);
                crate::print_or_json(&val, json || global_json, &human)
            }
            EvolutionAction::Promote {
                candidate_id,
                expected_zone01_hash_sha256,
                has_cedar_smt_proof,
                reason,
                state_dir,
                json,
            } => {
                let req = EvolutionCandidatePromoteReqV1 {
                    candidate_id: parse_hex_exact::<16>(&candidate_id, "candidate_id")?,
                    expected_zone01_hash_sha256: parse_hex_exact::<32>(
                        &expected_zone01_hash_sha256,
                        "expected_zone01_hash_sha256",
                    )?,
                    has_cedar_smt_proof,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: EvolutionCandidatePromoteRespV1 =
                    crate::client::rpc_call_structured_with_ext_caps(
                        &dir,
                        SocketPlane::Client,
                        rpc_kind::CMD_EVOLUTION_CANDIDATE_PROMOTE,
                        &req,
                        &[EXT_CAP_EVOLUTION_V1],
                    )
                    .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "candidate={} state={} audit_seq={}",
                    hex_lower(&resp.candidate.candidate_id),
                    resp.candidate.state.as_str(),
                    resp.audit_event_seq
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
            EvolutionAction::Freeze {
                clear,
                reason,
                state_dir,
                json,
            } => {
                let req = EvolutionFreezeReqV1 {
                    freeze: !clear,
                    reason,
                };
                let dir = state_dir.unwrap_or_else(crate::default_state_dir);
                let resp: EvolutionFreezeRespV1 = crate::client::rpc_call_structured_with_ext_caps(
                    &dir,
                    SocketPlane::Client,
                    rpc_kind::CMD_EVOLUTION_FREEZE,
                    &req,
                    &[EXT_CAP_EVOLUTION_V1],
                )
                .map_err(|e| e.to_string())?;
                let val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
                let human = format!(
                    "frozen={} freeze_epoch={} audit_seq={}",
                    resp.frozen, resp.freeze_epoch, resp.audit_event_seq
                );
                crate::print_or_json(&val, json || global_json, &human)
            }
        }
    }
}
