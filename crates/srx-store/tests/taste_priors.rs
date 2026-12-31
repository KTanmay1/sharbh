#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Materialized `taste_priors` state machine, secret scrubbing, and `org_policy_state`
//! `reset_epoch` tests (`RFC-H1`).

use srx_kernel::KernelError;
use srx_proto::{
    EscapeSeverity, HavoEscapeRecordReq, HavoSampleReportReq, HavoSurface, ObligationKind,
    OverrideKind, Reversibility, ReviewTier, TasteEventKind, TasteEventRecordReq,
    TasteMutateAction, TastePriorMutateReq,
};
use srx_store::KernelStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn ev(
    repo: [u8; 32],
    id_byte: u8,
    key: &str,
    val: &str,
    kind: TasteEventKind,
    epoch: u64,
) -> TasteEventRecordReq {
    TasteEventRecordReq {
        repo_root_hash: repo,
        source_event_id: [id_byte; 16],
        session_id: [0xAA; 16],
        decision_key: key.to_owned(),
        default_value: val.to_owned(),
        obligation_kind: Some(ObligationKind::FormatOnly),
        ast_category_ref: Some([0xBB; 32]),
        kind,
        expected_reset_epoch: epoch,
    }
}

#[test]
fn taste_priors_transitions_dedup_undo_forget_and_reset_epoch() -> TestResult {
    let store = KernelStore::open_in_memory()?;
    let repo = [0x11; 32];
    let t0 = 1_700_000_000_000_000_000;

    assert_eq!(store.get_taste_reset_epoch(&repo)?, 0);

    // Accept #1 and #2 -> below silent-default threshold (3).
    let r1 = store.record_taste_event_tx(
        &ev(
            repo,
            1,
            "fmt:comma",
            " always  on ",
            TasteEventKind::Accept,
            0,
        ),
        Reversibility::Reversible,
        t0,
    )?;
    assert!(!r1.deduped);
    assert_eq!((r1.accept_count, r1.reject_count), (1, 0));

    // Replaying source_event_id = 1 deduplicates without incrementing.
    let dup = store.record_taste_event_tx(
        &ev(repo, 1, "fmt:comma", "always on", TasteEventKind::Accept, 0),
        Reversibility::Reversible,
        t0 + 1,
    )?;
    assert!(dup.deduped);
    assert_eq!(dup.accept_count, 1);

    let r2 = store.record_taste_event_tx(
        &ev(repo, 2, "fmt:comma", "always on", TasteEventKind::Accept, 0),
        Reversibility::Reversible,
        t0 + 2,
    )?;
    assert_eq!(r2.accept_count, 2);

    let r3 = store.record_taste_event_tx(
        &ev(repo, 3, "fmt:comma", "always on", TasteEventKind::Accept, 0),
        Reversibility::Reversible,
        t0 + 3,
    )?;
    assert_eq!(r3.accept_count, 3);
    let priors = store.list_taste_priors(&repo, false, 10)?;
    assert_eq!(priors[0].default_value, "always on");
    assert_eq!(priors[0].reversibility, Reversibility::Reversible);

    // UndoToast decrements accept_count and increments reject_count.
    let undo = store.record_taste_event_tx(
        &ev(
            repo,
            4,
            "fmt:comma",
            "always on",
            TasteEventKind::UndoToast,
            0,
        ),
        Reversibility::Reversible,
        t0 + 4,
    )?;
    assert_eq!((undo.accept_count, undo.reject_count), (2, 1));

    // Reject with mismatched default_value returns InvalidInput("StaleDefault").
    let stale = store.record_taste_event_tx(
        &ev(repo, 5, "fmt:comma", "different", TasteEventKind::Reject, 0),
        Reversibility::Reversible,
        t0 + 5,
    );
    assert!(matches!(stale, Err(KernelError::InvalidInput(msg)) if msg == "StaleDefault"));

    // Accept with different default_value resets accept_count = 1 while keeping reject_count = 1.
    let alt = store.record_taste_event_tx(
        &ev(repo, 6, "fmt:comma", "never", TasteEventKind::Accept, 0),
        Reversibility::HardToReverse,
        t0 + 6,
    )?;
    assert_eq!((alt.accept_count, alt.reject_count), (1, 1));
    // Reversibility never downgrades from HardToReverse back to Reversible.
    let priors = store.list_taste_priors(&repo, false, 10)?;
    assert_eq!(priors[0].reversibility, Reversibility::HardToReverse);

    // PinRule attaches pinned_rule_id.
    store.mutate_taste_prior_tx(
        &TastePriorMutateReq {
            repo_root_hash: repo,
            decision_key: Some("fmt:comma".to_owned()),
            pinned_rule_id: Some("rule-fmt-1".to_owned()),
            action: TasteMutateAction::PinRule,
            expected_reset_epoch: 0,
        },
        t0 + 7,
    )?;

    // Forget blocks further events with PolicyDenied.
    store.mutate_taste_prior_tx(
        &TastePriorMutateReq {
            repo_root_hash: repo,
            decision_key: Some("fmt:comma".to_owned()),
            pinned_rule_id: None,
            action: TasteMutateAction::Forget,
            expected_reset_epoch: 0,
        },
        t0 + 8,
    )?;
    assert!(store.list_taste_priors(&repo, false, 10)?.is_empty());
    assert_eq!(store.list_taste_priors(&repo, true, 10)?.len(), 1);
    let after_forget = store.record_taste_event_tx(
        &ev(repo, 7, "fmt:comma", "never", TasteEventKind::Accept, 0),
        Reversibility::Reversible,
        t0 + 9,
    );
    assert!(matches!(after_forget, Err(KernelError::PolicyDenied(_))));

    // ResetAll bootstraps org_policy_state epoch -> 1, clears counts & forgotten_ns, preserves pin.
    let reset = store.mutate_taste_prior_tx(
        &TastePriorMutateReq {
            repo_root_hash: repo,
            decision_key: None,
            pinned_rule_id: None,
            action: TasteMutateAction::ResetAll,
            expected_reset_epoch: 0,
        },
        t0 + 10,
    )?;
    assert_eq!(reset.reset_epoch, 1);
    assert_eq!(store.get_taste_reset_epoch(&repo)?, 1);
    let priors = store.list_taste_priors(&repo, false, 10)?;
    assert_eq!(priors[0].accept_count, 0);
    assert_eq!(priors[0].reject_count, 0);
    assert_eq!(priors[0].forgotten_ns, None);
    assert_eq!(priors[0].pinned_rule_id.as_deref(), Some("rule-fmt-1"));
    assert_eq!(priors[0].reset_epoch, 1);

    // Old epoch rejected fail-closed.
    assert!(matches!(
        store.record_taste_event_tx(
            &ev(repo, 8, "fmt:comma", "never", TasteEventKind::Accept, 0),
            Reversibility::Reversible,
            t0 + 11,
        ),
        Err(KernelError::PolicyDenied(_))
    ));

    // Prune dedup table removes entries strictly older than cutoff_ns.
    let pruned = store.prune_taste_event_dedup(t0 + 4)?;
    assert_eq!(pruned, 3);
    Ok(())
}

#[test]
fn taste_rejects_secrets_html_comments_bidi_and_havo_summary_excludes_web_and_escapes() -> TestResult
{
    let store = KernelStore::open_in_memory()?;
    let repo = [0x22; 32];
    let t0 = 1_700_000_000_000_000_000;

    for bad_val in [
        "sk-proj-1234567890abcdefghijklmnop",
        "ok <!-- hidden -->",
        "ok -->",
        "line1\nline2",
        "rtl\u{202E}spoof",
    ] {
        let res = store.record_taste_event_tx(
            &ev(repo, 99, "fmt:bad", bad_val, TasteEventKind::Accept, 0),
            Reversibility::Reversible,
            t0,
        );
        assert!(res.is_err(), "expected rejection for {bad_val:?}");
    }

    // HAVO rollup summary excludes WebZeroJs and escape rows from focus groups.
    let sample_cli = HavoSampleReportReq {
        source_event_id: [1; 16],
        task_id: [2; 16],
        change_id: [3; 16],
        session_id: [4; 16],
        review_id: None,
        repo_id: "sharbh".to_owned(),
        surface: HavoSurface::Cli,
        obligation_kind: ObligationKind::FormatOnly,
        tier: ReviewTier::AutoVerified,
        active_review_ms: 1_500,
        human_wait_ms: 5_000,
        prompt_interrupts: 2,
        policy_approvals_shown: 1,
        assumptions_overridden: 0,
        override_kind: OverrideKind::None,
        cost_micro_usd: 10,
        verified_outcome_digest: Some([5; 32]),
    };
    assert!(!store.record_havo_event(&sample_cli, ReviewTier::AutoVerified, true, t0)?);
    assert!(store.record_havo_event(&sample_cli, ReviewTier::AutoVerified, true, t0)?);

    let mut sample_web = sample_cli;
    sample_web.source_event_id = [6; 16];
    sample_web.surface = HavoSurface::WebZeroJs;
    store.record_havo_event(&sample_web, ReviewTier::AutoVerified, true, t0 + 1)?;

    let esc = HavoEscapeRecordReq {
        source_event_id: [7; 16],
        repo_id: "sharbh".to_owned(),
        review_id: [8; 16],
        severity: EscapeSeverity::P0,
        reason: "regression".to_owned(),
        escape_incident_id: "inc-77".to_owned(),
    };
    assert!(!store.record_havo_escape_event(&esc, ReviewTier::AutoVerified, t0 + 2)?);
    assert!(store.record_havo_escape_event(&esc, ReviewTier::AutoVerified, t0 + 2)?);

    let summary = store.query_havo_summary("sharbh", t0, 100)?;
    assert_eq!(summary.measured_groups, vec![(1_500, 2)]);
    assert_eq!(summary.measured_non_web_events, 1);
    assert_eq!(summary.total_non_web_events, 1);
    assert_eq!(summary.web_zero_js_count, 1);
    assert_eq!(summary.p0_p1_escapes, 1);
    assert!(!summary.truncated);
    Ok(())
}
