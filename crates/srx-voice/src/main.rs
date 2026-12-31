#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-voice` disposable worker CLI supporting `--help`, `--version`, `--self-test`, `dictate`, and `phonemize`.

use srx_onnx::OnnxModelKind;
use srx_proto::{
    ActionRisk, ApprovalDecision, ApprovalReceipt, ContentDigest, EgressTier, HardwareSig, LeaseId,
    ResourceGrant, SessionId, Sha256Digest, VoiceVocab,
};
use srx_voice::{
    G2pBackend, HalfDuplexLeaseGuard, LoquiCompatibleG2p, OfflineKokoroPipeline,
    OfflineParakeetPipeline, PcmPreRollRing, SileroCompatibleVad, SttPipeline, TtsPipeline,
    VAD_FRAME_SAMPLES, VoiceActionVerdict, VoiceState, VoiceTranscriptDraft, VoiceVadController,
    ensure_offline_audio_boundary, evaluate_voice_action_barrier, validate_weight_license,
};
use std::env;
use std::process::ExitCode;

const MAX_CLI_VOCAB_ENTRIES: usize = 64;

fn print_help() {
    println!("srx-voice - Offline local voice dictation and TTS worker for Sharbh");
    println!();
    println!("USAGE:");
    println!("  srx-voice --self-test");
    println!(
        "  srx-voice dictate --text <transcript> [--term <word>]... [--alias <from>=<to>]... [--confidence-bps <u16>] [--risk read-only|local-write|external-mutation|destructive] [--egress airgap|lan|internet] [--upload-url <url>] [--speaker-id] [--json]"
    );
    println!("  srx-voice phonemize --text <utterance> [--barge-in] [--json]");
    println!("  srx-voice --help");
    println!("  srx-voice --version");
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn validate_clean_text(raw: &str, flag: &str) -> Result<String, String> {
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(format!(
            "invalid {flag}: must be trimmed non-empty text without control or invisible chars"
        ));
    }
    Ok(raw.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn run_dictate(
    text: String,
    terms: Vec<String>,
    aliases: Vec<(String, String)>,
    confidence_bps: u16,
    risk: ActionRisk,
    egress: EgressTier,
    upload_url: Option<String>,
    speaker_id: bool,
    as_json: bool,
) -> Result<String, String> {
    ensure_offline_audio_boundary(egress, upload_url.as_deref()).map_err(|e| e.to_string())?;

    let mut ring = PcmPreRollRing::new(VAD_FRAME_SAMPLES * 4);
    let mut ctrl = VoiceVadController::new(SileroCompatibleVad::default());
    ctrl.enter_standby(0);
    let speech_frame = vec![2_000i16; VAD_FRAME_SAMPLES];
    let _ = ctrl.process_frame(&speech_frame, &mut ring, 1);
    let vad_state = ctrl.process_frame(&speech_frame, &mut ring, 2);
    if vad_state != VoiceState::VoiceMicLive {
        return Err("VAD did not enter VoiceMicLive".to_owned());
    }

    let vocab = VoiceVocab {
        terms,
        aliases,
        max_terms: MAX_CLI_VOCAB_ENTRIES as u32,
    };
    let stt = OfflineParakeetPipeline::new(Some(text));
    let reranked = stt
        .transcribe_offline(&speech_frame, &vocab)
        .map_err(|e| e.to_string())?;
    let model_id = OnnxModelKind::ParakeetTdt06bInt8.model_id();
    let draft = VoiceTranscriptDraft::from_transcript(reranked, confidence_bps, model_id);
    let verdict = evaluate_voice_action_barrier(
        &draft,
        risk,
        None,
        ContentDigest([1u8; 32]),
        1,
        speaker_id,
    )
    .map_err(|e| e.to_string())?;
    let verdict_label = match verdict {
        VoiceActionVerdict::StageDraftOnly => "stage_draft_only",
        VoiceActionVerdict::ApprovedWithReceipt { .. } => "approved_with_receipt",
    };

    if as_json {
        Ok(format!(
            "{{\"transcript\":\"{}\",\"confidence_bps\":{},\"model_id\":\"{}\",\"human_approved\":false,\"verdict\":\"{}\",\"vad_state\":\"{}\"}}",
            escape_json_str(&draft.text),
            draft.confidence_bps,
            escape_json_str(model_id),
            verdict_label,
            vad_state.glyph_id(),
        ))
    } else {
        Ok(format!(
            "srx-voice dictate OK: verdict={verdict_label} confidence_bps={} transcript={}",
            draft.confidence_bps, draft.text
        ))
    }
}

fn run_phonemize(text: &str, barge_in: bool, as_json: bool) -> Result<String, String> {
    let phonemes = LoquiCompatibleG2p::new()
        .phonemize(text)
        .map_err(|e| e.to_string())?;
    let mut ring = PcmPreRollRing::new(VAD_FRAME_SAMPLES * 4);
    let mut ctrl = VoiceVadController::new(SileroCompatibleVad::default());
    if barge_in {
        ctrl.enter_standby(0);
        let speech_frame = vec![2_000i16; VAD_FRAME_SAMPLES];
        let _ = ctrl.process_frame(&speech_frame, &mut ring, 1);
        let _ = ctrl.process_frame(&speech_frame, &mut ring, 2);
    }
    let samples = OfflineKokoroPipeline::new()
        .synthesize_offline(&phonemes, &ctrl.barge_in)
        .map_err(|e| e.to_string())?;
    let barge_in_zeroed = barge_in && samples.iter().all(|&s| s == 0);
    if as_json {
        Ok(format!(
            "{{\"phoneme_count\":{},\"sample_count\":{},\"barge_in\":{barge_in},\"barge_in_zeroed\":{barge_in_zeroed}}}",
            phonemes.len(),
            samples.len()
        ))
    } else {
        Ok(format!(
            "srx-voice phonemize OK: phonemes={} samples={} barge_in_zeroed={barge_in_zeroed}",
            phonemes.len(),
            samples.len()
        ))
    }
}

fn run_self_test() -> Result<String, String> {
    validate_weight_license("MIT", None).map_err(|e| format!("MIT license: {e}"))?;
    validate_weight_license("Apache-2.0", None).map_err(|e| format!("Apache license: {e}"))?;
    validate_weight_license("CC-BY-4.0", Some("NVIDIA Parakeet attribution"))
        .map_err(|e| format!("CC-BY-4.0 attributed: {e}"))?;
    if validate_weight_license("CC-BY-4.0", None).is_ok() {
        return Err("unattributed CC-BY-4.0 was allowed".to_owned());
    }
    if validate_weight_license("GPL-3.0", None).is_ok() {
        return Err("GPL-3.0 weight license was allowed".to_owned());
    }

    ensure_offline_audio_boundary(EgressTier::AirgapLocal, None)
        .map_err(|e| format!("airgap local none: {e}"))?;
    if ensure_offline_audio_boundary(EgressTier::AirgapLocal, Some("https://cloud.example/mic"))
        .is_ok()
    {
        return Err("airgap audio upload was allowed".to_owned());
    }

    let mut ring = PcmPreRollRing::new(VAD_FRAME_SAMPLES * 4);
    let mut ctrl = VoiceVadController::new(SileroCompatibleVad::default());
    ctrl.enter_standby(0);
    let speech_frame = vec![2_000i16; VAD_FRAME_SAMPLES];
    let _ = ctrl.process_frame(&speech_frame, &mut ring, 1);
    let st = ctrl.process_frame(&speech_frame, &mut ring, 2);
    if st != VoiceState::VoiceMicLive || st.glyph_id() != "mic" {
        return Err("VAD did not enter VoiceMicLive".to_owned());
    }
    let mut tts_buf = vec![100i16; 16];
    if !ctrl.apply_barge_in_zero_fill(&mut tts_buf) || tts_buf.iter().any(|&s| s != 0) {
        return Err("barge-in zero-fill failed".to_owned());
    }

    let g2p = LoquiCompatibleG2p::new();
    let ph = g2p
        .phonemize("sharbh build passed")
        .map_err(|e| format!("g2p: {e}"))?;
    if ph.is_empty() {
        return Err("g2p returned empty phonemes".to_owned());
    }
    let kokoro = OfflineKokoroPipeline::new();
    let synth = kokoro
        .synthesize_offline(&ph, &ctrl.barge_in)
        .map_err(|e| format!("kokoro: {e}"))?;
    if synth.iter().any(|&s| s != 0) {
        return Err("kokoro did not honor active barge-in zero-fill".to_owned());
    }

    let mut lease = HalfDuplexLeaseGuard::new();
    let grant = ResourceGrant {
        grant_id: LeaseId([1u8; 16]),
        owner_worker: "srx-voice".to_owned(),
        cpu_mb: 256,
        vram_mb: 1024,
        priority: 1,
        expires_ns: 1000,
    };
    lease
        .acquire(grant, 850, 10)
        .map_err(|e| format!("lease acquire: {e}"))?;
    let vocab = VoiceVocab {
        terms: vec!["Sharbh".to_owned()],
        aliases: vec![("sharp".to_owned(), "Sharbh".to_owned())],
        max_terms: 64,
    };
    let stt = OfflineParakeetPipeline::new(Some("check sharp".to_owned()));
    let text = stt
        .transcribe_offline(&speech_frame, &vocab)
        .map_err(|e| format!("stt: {e}"))?;
    if text != "check Sharbh" {
        return Err(format!("vocab rerank mismatch: {text}"));
    }
    let _ = lease.terminate_and_reclaim(&mut ring);
    if !ring.is_empty() || lease.active_grant().is_some() {
        return Err("lease reclaim did not clear ring".to_owned());
    }

    let draft = VoiceTranscriptDraft::from_transcript(
        text,
        9_500,
        OnnxModelKind::ParakeetTdt06bInt8.model_id(),
    );
    let digest = ContentDigest([7u8; 32]);
    if evaluate_voice_action_barrier(
        &draft,
        ActionRisk::ExternalMutation,
        None,
        digest,
        10,
        false,
    )
    .is_ok()
    {
        return Err("ExternalMutation allowed without ApprovalReceipt".to_owned());
    }
    let receipt = ApprovalReceipt {
        receipt_id: [9u8; 16],
        host_node_id: [0u8; 32],
        device_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        request_id: [3u8; 16],
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        action_digest: digest,
        decision: ApprovalDecision::ApproveOnce,
        expires_ns: 100,
        signature: HardwareSig::Ed25519([0x11u8; 64]),
    };
    match evaluate_voice_action_barrier(
        &draft,
        ActionRisk::ExternalMutation,
        Some(&receipt),
        digest,
        10,
        false,
    ) {
        Ok(VoiceActionVerdict::ApprovedWithReceipt { .. }) => {}
        other => return Err(format!("expected ApprovedWithReceipt, got {other:?}")),
    }

    Ok(
        "srx-voice self-test OK: license=pass airgap=pass vad=pass g2p=pass lease=pass safety=pass"
            .to_owned(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliAction {
    Help,
    Version,
    SelfTest,
    Dictate {
        text: String,
        terms: Vec<String>,
        aliases: Vec<(String, String)>,
        confidence_bps: u16,
        risk: ActionRisk,
        egress: EgressTier,
        upload_url: Option<String>,
        speaker_id: bool,
        as_json: bool,
    },
    Phonemize {
        text: String,
        barge_in: bool,
        as_json: bool,
    },
}

use srx_proto::is_invisible_format as is_invisible_or_bidi;

fn sanitize_err_args(args: &[&str]) -> String {
    const MAX_CHARS: usize = 128;
    let mut out = String::new();
    let mut count = 0usize;
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            if count >= MAX_CHARS {
                out.push_str("...");
                break;
            }
            out.push(' ');
            count += 1;
        }
        for ch in arg.chars() {
            if count >= MAX_CHARS {
                out.push_str("...");
                return out;
            }
            if ch.is_control() || is_invisible_or_bidi(ch) {
                out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
            } else {
                out.push(ch);
            }
            count += 1;
        }
    }
    out
}

fn next_flag<'a>(args: &'a [&'a str], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .copied()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_dictate_args(args: &[&str]) -> Result<CliAction, String> {
    let mut text: Option<String> = None;
    let mut terms: Vec<String> = Vec::new();
    let mut aliases: Vec<(String, String)> = Vec::new();
    let mut confidence_bps: Option<u16> = None;
    let mut risk: Option<ActionRisk> = None;
    let mut egress: Option<EgressTier> = None;
    let mut upload_url: Option<String> = None;
    let mut speaker_id = false;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "--text" => {
                if text.is_some() {
                    return Err("duplicate flag --text".to_owned());
                }
                let raw = next_flag(args, &mut i, "--text")?;
                text = Some(validate_clean_text(raw, "--text")?);
            }
            "--term" => {
                if terms.len() >= MAX_CLI_VOCAB_ENTRIES {
                    return Err(format!("too many --term entries (max {MAX_CLI_VOCAB_ENTRIES})"));
                }
                let raw = next_flag(args, &mut i, "--term")?;
                terms.push(validate_clean_text(raw, "--term")?);
            }
            "--alias" => {
                if aliases.len() >= MAX_CLI_VOCAB_ENTRIES {
                    return Err(format!(
                        "too many --alias entries (max {MAX_CLI_VOCAB_ENTRIES})"
                    ));
                }
                let raw = next_flag(args, &mut i, "--alias")?;
                let Some((from, to)) = raw.split_once('=') else {
                    return Err("invalid --alias: expected <from>=<to>".to_owned());
                };
                aliases.push((
                    validate_clean_text(from, "--alias")?,
                    validate_clean_text(to, "--alias")?,
                ));
            }
            "--confidence-bps" => {
                if confidence_bps.is_some() {
                    return Err("duplicate flag --confidence-bps".to_owned());
                }
                let raw = next_flag(args, &mut i, "--confidence-bps")?;
                let val = raw
                    .parse::<u16>()
                    .map_err(|_| "invalid --confidence-bps value".to_owned())?;
                if val > 10_000 {
                    return Err("--confidence-bps must be in 0..=10000".to_owned());
                }
                confidence_bps = Some(val);
            }
            "--risk" => {
                if risk.is_some() {
                    return Err("duplicate flag --risk".to_owned());
                }
                let raw = next_flag(args, &mut i, "--risk")?;
                let parsed = match raw {
                    "read-only" => ActionRisk::ReadOnly,
                    "local-write" => ActionRisk::LocalStateWrite,
                    "external-mutation" => ActionRisk::ExternalMutation,
                    "destructive" => ActionRisk::DestructiveOrPrivilege,
                    _ => {
                        return Err(format!(
                            "invalid --risk '{}'",
                            sanitize_err_args(&[raw])
                        ));
                    }
                };
                risk = Some(parsed);
            }
            "--egress" => {
                if egress.is_some() {
                    return Err("duplicate flag --egress".to_owned());
                }
                let raw = next_flag(args, &mut i, "--egress")?;
                let parsed = match raw {
                    "airgap" => EgressTier::AirgapLocal,
                    "lan" => EgressTier::LanVpnMesh,
                    "internet" => EgressTier::InternetRelay,
                    _ => {
                        return Err(format!(
                            "invalid --egress '{}'",
                            sanitize_err_args(&[raw])
                        ));
                    }
                };
                egress = Some(parsed);
            }
            "--upload-url" => {
                if upload_url.is_some() {
                    return Err("duplicate flag --upload-url".to_owned());
                }
                let raw = next_flag(args, &mut i, "--upload-url")?;
                upload_url = Some(validate_clean_text(raw, "--upload-url")?);
            }
            "--speaker-id" => speaker_id = true,
            "--json" => as_json = true,
            other => {
                return Err(format!(
                    "unknown dictate option: {}",
                    sanitize_err_args(&[other])
                ));
            }
        }
        i += 1;
    }
    Ok(CliAction::Dictate {
        text: text.ok_or_else(|| "missing required --text <transcript>".to_owned())?,
        terms,
        aliases,
        confidence_bps: confidence_bps.unwrap_or(9_500),
        risk: risk.unwrap_or(ActionRisk::ReadOnly),
        egress: egress.unwrap_or(EgressTier::AirgapLocal),
        upload_url,
        speaker_id,
        as_json,
    })
}

fn parse_phonemize_args(args: &[&str]) -> Result<CliAction, String> {
    let mut text: Option<String> = None;
    let mut barge_in = false;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "--text" => {
                if text.is_some() {
                    return Err("duplicate flag --text".to_owned());
                }
                let raw = next_flag(args, &mut i, "--text")?;
                text = Some(validate_clean_text(raw, "--text")?);
            }
            "--barge-in" => barge_in = true,
            "--json" => as_json = true,
            other => {
                return Err(format!(
                    "unknown phonemize option: {}",
                    sanitize_err_args(&[other])
                ));
            }
        }
        i += 1;
    }
    Ok(CliAction::Phonemize {
        text: text.ok_or_else(|| "missing required --text <utterance>".to_owned())?,
        barge_in,
        as_json,
    })
}

fn parse_cli_args(args: &[&str]) -> Result<CliAction, String> {
    match args {
        [] | ["--help" | "-h"] => Ok(CliAction::Help),
        ["--version" | "-V"] => Ok(CliAction::Version),
        ["--self-test"] => Ok(CliAction::SelfTest),
        ["dictate", rest @ ..] => parse_dictate_args(rest),
        ["phonemize", rest @ ..] => parse_phonemize_args(rest),
        _ => Err(format!("invalid arguments: {}", sanitize_err_args(args))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match parse_cli_args(&refs) {
        Ok(CliAction::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Ok(CliAction::Version) => {
            println!("srx-voice {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(CliAction::SelfTest) => match run_self_test() {
            Ok(line) => {
                println!("{line}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        Ok(CliAction::Dictate {
            text,
            terms,
            aliases,
            confidence_bps,
            risk,
            egress,
            upload_url,
            speaker_id,
            as_json,
        }) => match run_dictate(
            text,
            terms,
            aliases,
            confidence_bps,
            risk,
            egress,
            upload_url,
            speaker_id,
            as_json,
        ) {
            Ok(line) => {
                println!("{line}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        Ok(CliAction::Phonemize {
            text,
            barge_in,
            as_json,
        }) => match run_phonemize(&text, barge_in, as_json) {
            Ok(line) => {
                println!("{line}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CliAction, parse_cli_args};

    #[test]
    fn parses_supported_cli_flags() {
        assert_eq!(parse_cli_args(&[]), Ok(CliAction::Help));
        assert_eq!(parse_cli_args(&["--help"]), Ok(CliAction::Help));
        assert_eq!(parse_cli_args(&["-h"]), Ok(CliAction::Help));
        assert_eq!(parse_cli_args(&["--version"]), Ok(CliAction::Version));
        assert_eq!(parse_cli_args(&["-V"]), Ok(CliAction::Version));
        assert_eq!(parse_cli_args(&["--self-test"]), Ok(CliAction::SelfTest));
    }

    #[test]
    fn rejects_trailing_and_sanitizes_control_bidi_args() {
        assert!(parse_cli_args(&["--version", "extra"]).is_err());
        assert!(parse_cli_args(&["--self-test", "--help"]).is_err());

        let err = match parse_cli_args(&["\x1b[31m\u{202E}bad\u{3164}"]) {
            Err(e) => e,
            Ok(action) => panic!("expected error, got {action:?}"),
        };
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\u{202E}'));
        assert!(!err.contains('\u{3164}'));
        assert!(err.contains("\\u{001B}"));
        assert!(err.contains("\\u{202E}"));
        assert!(err.contains("\\u{3164}"));
    }

    #[test]
    fn truncates_oversized_invalid_argument_errors() {
        let huge = "x".repeat(300);
        let err = match parse_cli_args(&[huge.as_str()]) {
            Err(e) => e,
            Ok(action) => panic!("expected error, got {action:?}"),
        };
        assert!(err.ends_with("..."));
        assert!(err.len() < 200);
    }

    #[test]
    fn dictate_and_phonemize_enforce_vocab_airgap_risk_speaker_id_and_barge_in() {
        let ok = super::run_dictate(
            "check sharp build".to_owned(),
            vec!["Sharbh".to_owned()],
            vec![("sharp".to_owned(), "Sharbh".to_owned())],
            9_500,
            srx_proto::ActionRisk::ReadOnly,
            srx_proto::EgressTier::AirgapLocal,
            None,
            false,
            true,
        )
        .unwrap_or_else(|e| panic!("valid dictate failed: {e}"));
        assert!(ok.contains("\"transcript\":\"check Sharbh build\""));
        assert!(ok.contains("\"human_approved\":false"));
        assert!(ok.contains("\"verdict\":\"stage_draft_only\""));

        // Airgap audio upload must fail closed.
        assert!(
            super::run_dictate(
                "hello".to_owned(),
                vec![],
                vec![],
                9_500,
                srx_proto::ActionRisk::ReadOnly,
                srx_proto::EgressTier::AirgapLocal,
                Some("https://cloud.example/mic".to_owned()),
                false,
                true,
            )
            .is_err()
        );

        // ExternalMutation without ApprovalReceipt must fail closed.
        assert!(
            super::run_dictate(
                "deploy".to_owned(),
                vec![],
                vec![],
                9_500,
                srx_proto::ActionRisk::ExternalMutation,
                srx_proto::EgressTier::AirgapLocal,
                None,
                false,
                true,
            )
            .is_err()
        );

        // Speaker-ID is permanently banned.
        assert!(
            super::run_dictate(
                "hello".to_owned(),
                vec![],
                vec![],
                9_500,
                srx_proto::ActionRisk::ReadOnly,
                srx_proto::EgressTier::AirgapLocal,
                None,
                true,
                true,
            )
            .is_err()
        );

        let ph_live = super::run_phonemize("sharbh build passed", false, true)
            .unwrap_or_else(|e| panic!("phonemize failed: {e}"));
        assert!(ph_live.contains("\"barge_in\":false"));
        assert!(!ph_live.contains("\"sample_count\":0"));

        let ph_barge = super::run_phonemize("sharbh build passed", true, true)
            .unwrap_or_else(|e| panic!("phonemize barge-in failed: {e}"));
        assert!(ph_barge.contains("\"barge_in_zeroed\":true"));
    }
}
