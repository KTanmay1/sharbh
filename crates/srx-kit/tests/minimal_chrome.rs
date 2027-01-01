//! Integration tests for Phase 1 pure-canvas chrome model (`design/minimal.md`).

use srx_kit::{
    CANONICAL_SURFACE_DEFAULTS, CHROME_DISMISS_GRACE_MS, CHROME_REVEAL_DWELL_MS,
    CHROME_ZONE0_DWELL_MS, ChromePolicyInput, ChromePolicyOverride, ChromePolicySurface,
    ChromePosture, ChromeRevealTrigger, EphemeralSurfaceMask, FocusFrame, FocusRestoreStack,
    MinimalShellState, PartRegion, UserSurfaceConfig, ZenModeState, Zone0PinReason,
    canonical_minimal_chrome_vectors_yaml, read_user_global_surface_config_from_text,
    resolve_chrome_policy, update_surface_config_toml,
};

#[test]
fn golden_yaml_fixture_matches_canonical_generator_byte_for_byte() {
    let generated = canonical_minimal_chrome_vectors_yaml();
    assert_eq!(generated, canonical_minimal_chrome_vectors_yaml());
    let fixture = include_str!("fixtures/minimal_chrome_vectors.yaml");
    assert_eq!(generated, fixture);
    assert!(fixture.contains("schema_version: 1\n"));
    assert!(fixture.contains("default_posture: canvas\n"));
    assert!(fixture.contains(&format!("reveal_dwell_ms: {CHROME_REVEAL_DWELL_MS}\n")));
    assert!(fixture.contains(&format!("dismiss_grace_ms: {CHROME_DISMISS_GRACE_MS}\n")));
    assert!(fixture.contains(&format!("zone0_dwell_ms: {CHROME_ZONE0_DWELL_MS}\n")));
}

#[test]
fn all_six_surfaces_default_to_canvas_and_tv_locks_read_only() {
    assert_eq!(
        CANONICAL_SURFACE_DEFAULTS.chrome_posture,
        ChromePosture::Canvas
    );

    for surface in ChromePolicySurface::ALL {
        let resolved = resolve_chrome_policy(ChromePolicyInput {
            surface,
            ..Default::default()
        });
        assert_eq!(resolved.effective_posture, ChromePosture::Canvas);
        assert_eq!(resolved.mask, EphemeralSurfaceMask::CANVAS);
        assert!(resolved.tabs_auto_hide);
        assert!(resolved.status_bar_auto_hide);
        assert!(!resolved.zone0_pierced);
        assert!(!resolved.repo_override_rejected);

        if surface == ChromePolicySurface::TvKiosk {
            assert_eq!(resolved.override_reason, ChromePolicyOverride::TvKioskLock);
            assert_eq!(resolved.reveal_duration_ms, 0);
        } else {
            assert_eq!(resolved.override_reason, ChromePolicyOverride::Default);
            assert_eq!(resolved.reveal_duration_ms, CHROME_REVEAL_DWELL_MS);
        }
    }

    // User Pinned posture cannot override TvKiosk (`INV-SURF-10`).
    let tv_pinned = resolve_chrome_policy(ChromePolicyInput {
        surface: ChromePolicySurface::TvKiosk,
        requested_posture: Some(ChromePosture::Pinned),
        tabs_auto_hide: Some(false),
        status_bar_auto_hide: Some(false),
        ..Default::default()
    });
    assert_eq!(tv_pinned.override_reason, ChromePolicyOverride::TvKioskLock);
    assert_eq!(tv_pinned.effective_posture, ChromePosture::Canvas);
    assert_eq!(tv_pinned.mask, EphemeralSurfaceMask::TV_KIOSK);
    assert!(tv_pinned.tabs_auto_hide);
    assert!(tv_pinned.status_bar_auto_hide);
    assert_eq!(tv_pinned.reveal_duration_ms, 0);
}

#[test]
fn inv_surf_02_rejects_repo_config_chrome_overrides() {
    for posture in [ChromePosture::Quiet, ChromePosture::Pinned] {
        let resolved = resolve_chrome_policy(ChromePolicyInput {
            surface: ChromePolicySurface::Desktop,
            requested_posture: Some(posture),
            from_repo_config: true,
            tabs_auto_hide: Some(false),
            status_bar_auto_hide: Some(false),
            ..Default::default()
        });
        assert!(resolved.repo_override_rejected);
        assert_eq!(resolved.effective_posture, ChromePosture::Canvas);
        assert_eq!(resolved.mask, EphemeralSurfaceMask::CANVAS);
        assert!(resolved.tabs_auto_hide);
        assert!(resolved.status_bar_auto_hide);
        assert_eq!(resolved.override_reason, ChromePolicyOverride::Default);
    }

    // User-global Quiet and Pinned postures succeed.
    let quiet = resolve_chrome_policy(ChromePolicyInput {
        requested_posture: Some(ChromePosture::Quiet),
        ..Default::default()
    });
    assert!(!quiet.repo_override_rejected);
    assert_eq!(quiet.effective_posture, ChromePosture::Quiet);
    assert_eq!(quiet.mask, EphemeralSurfaceMask::QUIET);
    assert_eq!(quiet.override_reason, ChromePolicyOverride::UserGlobal);

    let pinned = resolve_chrome_policy(ChromePolicyInput {
        requested_posture: Some(ChromePosture::Pinned),
        ..Default::default()
    });
    assert!(!pinned.repo_override_rejected);
    assert_eq!(pinned.effective_posture, ChromePosture::Pinned);
    assert_eq!(pinned.mask, EphemeralSurfaceMask::PINNED);
    assert_eq!(pinned.override_reason, ChromePolicyOverride::UserGlobal);
}

#[test]
fn every_zone0_pin_reason_pierces_canvas_across_all_surfaces() {
    for surface in ChromePolicySurface::ALL {
        for reason in Zone0PinReason::ALL {
            let resolved = resolve_chrome_policy(ChromePolicyInput {
                surface,
                requested_posture: Some(ChromePosture::Canvas),
                pin_reasons: reason.bit(),
                ..Default::default()
            });
            assert!(resolved.zone0_pierced);
            assert_eq!(resolved.pin_reasons, reason.bit());
            if surface == ChromePolicySurface::TvKiosk {
                assert_eq!(resolved.override_reason, ChromePolicyOverride::TvKioskLock);
            } else {
                assert_eq!(
                    resolved.override_reason,
                    ChromePolicyOverride::Zone0SafetyPierce
                );
            }
        }
    }

    let mut combined_mask = 0u8;
    let mut slugs = std::collections::BTreeSet::new();
    for reason in Zone0PinReason::ALL {
        assert_eq!(combined_mask & reason.bit(), 0);
        combined_mask |= reason.bit();
        assert!(slugs.insert(reason.as_str()));
    }
    assert_eq!(combined_mask, u8::MAX);
    assert_eq!(slugs.len(), 8);

    // Reveal trigger slugs are distinct and non-empty.
    let triggers = [
        ChromeRevealTrigger::PointerEdgeDwell.as_str(),
        ChromeRevealTrigger::TrackpadSwipe.as_str(),
        ChromeRevealTrigger::KeyboardPeek.as_str(),
        ChromeRevealTrigger::ScrollPullUp.as_str(),
        ChromeRevealTrigger::FocusLandmark.as_str(),
        ChromeRevealTrigger::AttentionAlert.as_str(),
    ];
    assert!(triggers.iter().all(|t| !t.is_empty()));
}

#[test]
fn accessibility_floor_restores_hairlines_landmarks_and_zero_motion() {
    let hc = resolve_chrome_policy(ChromePolicyInput {
        surface: ChromePolicySurface::Desktop,
        auto_hc: true,
        reduced_motion: true,
        accesskit_active: true,
        ..Default::default()
    });
    assert!(hc.restore_hc_hairlines);
    assert!(!hc.mask.hide_outer_borders);
    assert!(hc.accesskit_landmarks_always_reachable);
    assert_eq!(hc.reveal_duration_ms, 0);
    assert_eq!(hc.override_reason, ChromePolicyOverride::AccessibilityFloor);

    let tv_hc = resolve_chrome_policy(ChromePolicyInput {
        surface: ChromePolicySurface::TvKiosk,
        auto_hc: true,
        accesskit_active: true,
        ..Default::default()
    });
    assert!(tv_hc.restore_hc_hairlines);
    assert!(!tv_hc.mask.hide_outer_borders);
    assert!(tv_hc.accesskit_landmarks_always_reachable);
    assert_eq!(tv_hc.override_reason, ChromePolicyOverride::TvKioskLock);
}

#[test]
fn minimal_shell_state_posture_pins_and_serde_backcompat() {
    let mut shell = MinimalShellState::new();
    assert_eq!(shell.posture, ChromePosture::Canvas);
    assert_eq!(shell.mask, EphemeralSurfaceMask::CANVAS);
    assert!(!shell.has_any_zone0_pin());

    shell.set_posture(ChromePosture::Quiet);
    assert_eq!(shell.mask, EphemeralSurfaceMask::QUIET);
    shell.pin_zone0(Zone0PinReason::CloudEgressActive);
    assert!(shell.has_zone0_pin(Zone0PinReason::CloudEgressActive));
    assert!(shell.has_any_zone0_pin());

    let p = shell.resolve_policy(ChromePolicySurface::Desktop, false, false, false);
    assert!(p.zone0_pierced);
    assert_eq!(p.override_reason, ChromePolicyOverride::Zone0SafetyPierce);

    shell.clear_zone0(Zone0PinReason::CloudEgressActive);
    assert!(!shell.has_any_zone0_pin());

    let encoded = serde_json::to_string(&shell).unwrap_or_default();
    let decoded: MinimalShellState = serde_json::from_str(&encoded)
        .unwrap_or_else(|e| panic!("deserialize MinimalShellState: {e}"));
    assert_eq!(decoded, shell);

    // Older JSON without new fields defaults safely to Canvas pure-canvas posture.
    let legacy = r#"{"left_rail_open":false,"inspector_open":false,"terminal_drawer_open":false,"diff_drawer_open":false,"fidelity":3,"density":1,"turn_count":2}"#;
    let legacy_decoded: MinimalShellState =
        serde_json::from_str(legacy).unwrap_or_else(|e| panic!("deserialize legacy: {e}"));
    assert_eq!(
        legacy_decoded.fidelity,
        srx_proto::FidelityProfile::Balanced
    );
    assert_eq!(legacy_decoded.density, srx_kit::UiDensity::Normal);
    assert_eq!(legacy_decoded.posture, ChromePosture::Canvas);
    assert_eq!(legacy_decoded.mask, EphemeralSurfaceMask::CANVAS);
    assert_eq!(legacy_decoded.pin_reasons, 0);
}

#[test]
fn zen_mode_enter_exit_canvas_restores_posture_and_focus() {
    let mut zen = ZenModeState::default();
    let mut focus = FocusRestoreStack::new();
    let saved_frame = FocusFrame {
        region: PartRegion::WorkspaceRail,
        drawer_tool: None,
        focus_token: 42,
    };

    assert_eq!(zen.exit_canvas(&mut focus), None);
    let next = zen.enter_canvas(ChromePosture::Quiet, &mut focus, saved_frame);
    assert_eq!(next, ChromePosture::Canvas);
    assert!(zen.active);

    // Re-entering while active preserves the original posture and focus frame.
    let _ = zen.enter_canvas(
        ChromePosture::Pinned,
        &mut focus,
        FocusFrame::MAIN_STAGE_DEFAULT,
    );

    let restored = zen.exit_canvas(&mut focus);
    assert_eq!(restored, Some((ChromePosture::Quiet, saved_frame)));
    assert!(!zen.active);
    assert_eq!(zen.exit_canvas(&mut focus), None);
}

#[test]
fn user_surface_config_round_trips_minimal_keys_and_rejects_bidi() {
    let initial = "[surface]\nprofile = \"balanced\" # keep comment\n";
    let updated = update_surface_config_toml(
        initial,
        UserSurfaceConfig {
            chrome_posture: Some(ChromePosture::Canvas),
            tabs_auto_hide: Some(true),
            status_bar_auto_hide: Some(true),
            send_on_enter: Some(false),
            gestures_enabled: Some(true),
            ..Default::default()
        },
    );
    assert!(updated.contains("profile = \"balanced\" # keep comment"));
    assert!(updated.contains("chrome_posture = \"canvas\""));
    assert!(updated.contains("tabs_auto_hide = true"));
    assert!(updated.contains("status_bar_auto_hide = true"));
    assert!(updated.contains("send_on_enter = false"));
    assert!(updated.contains("gestures_enabled = true"));

    let parsed = read_user_global_surface_config_from_text(&updated);
    assert_eq!(parsed.chrome_posture, Some(ChromePosture::Canvas));
    assert_eq!(parsed.tabs_auto_hide, Some(true));
    assert_eq!(parsed.status_bar_auto_hide, Some(true));
    assert_eq!(parsed.send_on_enter, Some(false));
    assert_eq!(parsed.gestures_enabled, Some(true));

    // Reject BiDi, control chars, and invalid bool literals.
    let hostile = "\
[surface]
chrome_posture = \"pinned\u{202E}\"
tabs_auto_hide = \"yes\"
status_bar_auto_hide = \"true\x07\"
send_on_enter = 1
gestures_enabled = \"false\u{200B}\"
";
    assert_eq!(
        read_user_global_surface_config_from_text(hostile),
        UserSurfaceConfig::default()
    );
    assert_eq!(ChromePosture::parse_str("quiet\u{202E}"), None);
    assert_eq!(
        ChromePosture::parse_str("QUIET"),
        Some(ChromePosture::Quiet)
    );
}

#[test]
fn tv_sanitized_view_enforces_borderless_tiles_and_safe_area_zone0_banner() {
    let healthy = srx_kit::TvSanitizedView::new("Build Wallboard", "OK", 5, 10, None);
    assert!(healthy.has_borderless_tiles(false));
    assert!(!healthy.has_borderless_tiles(true));
    assert!(!healthy.has_zone0_safe_area_banner());
    let policy = healthy.chrome_policy(false);
    assert_eq!(policy.override_reason, ChromePolicyOverride::TvKioskLock);
    assert_eq!(policy.reveal_duration_ms, 0);
    assert!(healthy.authorize_mutation().is_err());

    let stale = srx_kit::TvSanitizedView::new("Build Wallboard", "OK", 5, 90, None);
    assert!(stale.stale);
    assert!(stale.has_zone0_safe_area_banner());
    let stale_policy = stale.chrome_policy(false);
    assert!(stale_policy.zone0_pierced);
    assert_eq!(
        stale_policy.override_reason,
        ChromePolicyOverride::TvKioskLock
    );
}
