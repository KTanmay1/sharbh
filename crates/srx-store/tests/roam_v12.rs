//! Integration tests for `srx-kernel.db` `v11 -> v12` migration (`CapFlags::ROAM_PARITY_V1`).

use rusqlite::Connection;
use srx_proto::{
    RoamCanvasOpDto, RoamCanvasTool, RoamInboxItemDto, RoamInheritMode, RoamInviteDto,
    RoamOnboardingDto, RoamPlaceDto, RoamPlaceKind, RoamRequestKind, RoamRole, RoamThingDto,
    RoamThingKind,
};
use srx_store::{
    KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
    KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL,
    KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL, KERNEL_V11_USER_VERSION, KERNEL_V27_TABLE_COUNT,
    KERNEL_V27_USER_VERSION, KernelStore, migration_backup_path_for,
};

#[test]
fn migrates_v11_to_v12_and_roundtrips_roam_tables() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = std::env::temp_dir().join(format!("srx-roam-v12-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp)?;
    let db_path = tmp.join("srx-kernel.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\nPRAGMA user_version = {KERNEL_V11_USER_VERSION};"
        ))?;
    }

    let store = KernelStore::open_at(&db_path, 1_000)?;
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V27_USER_VERSION);
    assert_eq!(store.user_version()?, KERNEL_V27_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V27_TABLE_COUNT);
    assert!(migration_backup_path_for(&db_path, KERNEL_V27_USER_VERSION).exists());

    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: "global".to_owned(),
            parent_id: None,
            kind: RoamPlaceKind::Global,
            title: "Global".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: true,
            archived: false,
            updated_ns: 100,
        },
        100,
    )?;
    assert_eq!(store.list_roam_places(false, 20)?.len(), 1);

    store.upsert_roam_thing(
        &RoamThingDto {
            thing_id: "t-doc".to_owned(),
            place_id: "global".to_owned(),
            kind: RoamThingKind::Document,
            inherit_mode: RoamInheritMode::Inherit,
            title: "Spec".to_owned(),
            payload_json: "{}".to_owned(),
            updated_ns: 100,
        },
        100,
    )?;
    store.upsert_roam_thing(
        &RoamThingDto {
            thing_id: "t-cfg".to_owned(),
            place_id: "global".to_owned(),
            kind: RoamThingKind::McpServer,
            inherit_mode: RoamInheritMode::OverrideHere,
            title: "MCP".to_owned(),
            payload_json: "{}".to_owned(),
            updated_ns: 100,
        },
        100,
    )?;
    assert_eq!(store.list_roam_things(false, 20)?.len(), 1);
    assert_eq!(store.list_roam_things(true, 20)?.len(), 2);

    store.set_roam_place_role("global", "mira", "person", RoamRole::Admin, 100)?;
    assert_eq!(
        store.get_roam_place_role("global", "mira")?,
        RoamRole::Admin
    );

    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-1".to_owned(),
            slug: "slug-1".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 5,
            used_count: 0,
            expires_ns: 9_999,
            revoked_ns: None,
        },
        100,
    )?;
    assert!(store.revoke_roam_invite("inv-1", 200)?);
    assert!(store.list_roam_invites(10)?[0].revoked_ns.is_some());

    store.set_roam_read_mark("sess-1", "mira", 500, 500)?;
    store.insert_roam_inbox_request(
        &RoamInboxItemDto {
            request_id: "req-1".to_owned(),
            session_id: "sess-1".to_owned(),
            place_id: "global".to_owned(),
            kind: RoamRequestKind::Question,
            title: "Pick branch".to_owned(),
            detail_json: "{}".to_owned(),
            status: "pending".to_owned(),
            created_ns: 100,
            resolved_ns: None,
        },
        100,
    )?;
    assert_eq!(store.list_roam_inbox_requests(10)?.len(), 1);
    assert_eq!(
        store
            .resolve_roam_inbox_request("req-1", "submitted", 200)?
            .map(|r| r.status),
        Some("submitted".to_owned())
    );

    store.append_roam_canvas_op(&RoamCanvasOpDto {
        op_id: "op-1".to_owned(),
        place_id: "global".to_owned(),
        author_id: "mira".to_owned(),
        tool: RoamCanvasTool::Box,
        payload_json: "{\"x\":10}".to_owned(),
        undone: false,
        created_ns: 100,
    })?;
    assert_eq!(store.list_roam_canvas_ops("global", 10)?.len(), 1);
    assert!(store.undo_last_roam_canvas_op("global", "mira")?);
    assert!(store.list_roam_canvas_ops("global", 10)?.is_empty());

    store.index_roam_message("m-1", "sess-1", "global", "mira", "ship roam parity", 100)?;
    assert_eq!(store.search_roam_messages("roam", None, 10)?.len(), 1);

    store.upsert_roam_onboarding(
        &RoamOnboardingDto {
            profile_id: "default".to_owned(),
            completed_mask: 0b111,
            current_step: 3,
            dismissed: false,
            reset: false,
            updated_ns: 100,
        },
        100,
    )?;
    assert_eq!(store.get_roam_onboarding("default")?.completed_mask, 0b111);

    // Subtree archive/restore, move cycle check + MovePreview, and plugin override persistence.
    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: "proj-a".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "Project A".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 100,
        },
        100,
    )?;
    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: "proj-b".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "Project B".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 100,
        },
        100,
    )?;
    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: "child-a".to_owned(),
            parent_id: Some("proj-a".to_owned()),
            kind: RoamPlaceKind::Session,
            title: "Child A".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 100,
        },
        100,
    )?;
    assert!(
        store
            .move_roam_place("proj-a", "child-a", false, 110)
            .is_err()
    );
    let preview = store.move_roam_place("child-a", "proj-b", true, 110)?;
    assert!(!preview.moved);
    assert_eq!(preview.subtree_size, 1);
    let moved = store.move_roam_place("child-a", "proj-b", false, 110)?;
    assert!(moved.moved);
    assert_eq!(store.archive_roam_place_subtree("proj-b", false, 120)?, 2);
    assert_eq!(store.archive_roam_place_subtree("proj-b", true, 130)?, 2);
    assert!(
        store
            .archive_roam_place_subtree("global", false, 130)
            .is_err()
    );

    store.set_roam_plugin_override("srx.canvas", false, 140)?;
    assert_eq!(
        store.get_roam_plugin_overrides()?.get("srx.canvas"),
        Some(&false)
    );
    assert!(
        !store
            .list_roam_things(true, 100)?
            .iter()
            .any(|t| t.thing_id.starts_with("plugin:")),
        "internal plugin override rows must not leak into list_roam_things"
    );

    // Transactional invite redemption checks max_uses, revoked, and expired states.
    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-once".to_owned(),
            slug: "once-slug".to_owned(),
            scope_place_id: "proj-b".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Editor,
            max_uses: 1,
            used_count: 0,
            expires_ns: 500,
            revoked_ns: None,
        },
        150,
    )?;
    let redeemed = store.redeem_roam_invite("once-slug", "alice", "User", 200)?;
    assert!(redeemed.accepted);
    assert_eq!(redeemed.place_id, "proj-b");
    assert_eq!(redeemed.role, RoamRole::Editor);
    assert_eq!(
        store.get_roam_place_role("proj-b", "alice")?,
        RoamRole::Editor
    );
    assert!(
        store
            .list_roam_invites(100)?
            .iter()
            .any(|i| i.slug == "once-slug" && i.used_count == 1)
    );
    assert!(
        store
            .redeem_roam_invite("once-slug", "bob", "User", 210)
            .is_err()
    );

    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-rev".to_owned(),
            slug: "rev-slug".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Viewer,
            max_uses: 5,
            used_count: 0,
            expires_ns: 500,
            revoked_ns: None,
        },
        150,
    )?;
    store.revoke_roam_invite("inv-rev", 160)?;
    assert!(
        store
            .redeem_roam_invite("rev-slug", "carol", "User", 200)
            .is_err()
    );

    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-exp".to_owned(),
            slug: "exp-slug".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 5,
            used_count: 0,
            expires_ns: 180,
            revoked_ns: None,
        },
        150,
    )?;
    assert!(
        store
            .redeem_roam_invite("exp-slug", "dave", "User", 200)
            .is_err()
    );

    drop(store);
    {
        let conn = Connection::open(&db_path)?;
        conn.pragma_update(None, "user_version", KERNEL_SCHEMA_VERSION + 1)?;
    }
    assert!(KernelStore::open_at(&db_path, 2_000).is_err());
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn search_escapes_like_wildcards_rejects_empty_and_move_rejects_archived_target()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = std::env::temp_dir().join(format!(
        "srx-roam-v12-like-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp)?;
    let db_path = tmp.join("kernel.sqlite");
    let store = KernelStore::open_at(&db_path, 1_000)?;

    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: "global".to_owned(),
            parent_id: None,
            kind: RoamPlaceKind::Global,
            title: "Global".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: true,
            archived: false,
            updated_ns: 10,
        },
        10,
    )?;
    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: "p-arch".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "Archived Target".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 10,
        },
        10,
    )?;
    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: "p-mv".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "Mover".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 10,
        },
        10,
    )?;
    store.archive_roam_place_subtree("p-arch", false, 20)?;
    assert!(store.move_roam_place("p-mv", "p-arch", false, 30).is_err());

    store.index_roam_message("m-plain", "s1", "global", "u1", "ordinary alpha note", 1)?;
    store.index_roam_message("m-lit", "s1", "global", "u1", "status 100%_ok done", 2)?;

    assert!(store.search_roam_messages("   ", None, 10)?.is_empty());
    let pct_hits = store.search_roam_messages("%", None, 10)?;
    assert_eq!(pct_hits.len(), 1);
    assert_eq!(pct_hits[0].msg_id, "m-lit");
    let under_hits = store.search_roam_messages("_", None, 10)?;
    assert_eq!(under_hits.len(), 1);
    assert_eq!(under_hits[0].msg_id, "m-lit");
    let exact_hits = store.search_roam_messages("100%_ok", None, 10)?;
    assert_eq!(exact_hits.len(), 1);
    assert_eq!(exact_hits[0].msg_id, "m-lit");

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn roam_store_enforces_restore_parent_archived_invite_replay_and_lifo_undo()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = std::env::temp_dir().join(format!("srx-roam-inv-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp)?;
    let store = KernelStore::open_at(&tmp.join("srx-kernel.db"), 1_000)?;
    for (id, parent, kind, title) in [
        ("global", None, RoamPlaceKind::Global, "Global"),
        ("p-parent", Some("global"), RoamPlaceKind::Project, "Parent"),
        ("p-child", Some("p-parent"), RoamPlaceKind::Project, "Child"),
    ] {
        store.upsert_roam_place(
            &RoamPlaceDto {
                place_id: id.to_owned(),
                parent_id: parent.map(str::to_owned),
                kind,
                title: title.to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: 10,
            },
            10,
        )?;
    }
    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-arch".to_owned(),
            slug: "slug-arch".to_owned(),
            scope_place_id: "p-child".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 2,
            used_count: 0,
            expires_ns: 9_999,
            revoked_ns: None,
        },
        10,
    )?;
    assert_eq!(store.archive_roam_place_subtree("p-parent", false, 20)?, 2);
    assert!(
        store
            .redeem_roam_invite("slug-arch", "u1", "person", 30)
            .is_err()
    );
    assert!(
        store
            .archive_roam_place_subtree("p-child", true, 30)
            .is_err()
    );
    assert_eq!(store.archive_roam_place_subtree("p-parent", true, 40)?, 2);
    let redeemed = store.redeem_roam_invite("slug-arch", "u1", "person", 50)?;
    assert_eq!(redeemed.place_id, "p-child");

    store.insert_roam_inbox_request(
        &RoamInboxItemDto {
            request_id: "req-replay".to_owned(),
            session_id: "s1".to_owned(),
            place_id: "global".to_owned(),
            kind: RoamRequestKind::Elevation,
            title: "Elevate".to_owned(),
            detail_json: "{}".to_owned(),
            status: "pending".to_owned(),
            created_ns: 10,
            resolved_ns: None,
        },
        10,
    )?;
    assert_eq!(
        store
            .resolve_roam_inbox_request("req-replay", "declined", 20)?
            .map(|r| r.status),
        Some("declined".to_owned())
    );
    assert!(
        store
            .resolve_roam_inbox_request("req-replay", "submitted", 30)
            .is_err()
    );

    for op_id in ["op-a", "op-b"] {
        store.append_roam_canvas_op(&RoamCanvasOpDto {
            op_id: op_id.to_owned(),
            place_id: "global".to_owned(),
            author_id: "mira".to_owned(),
            tool: RoamCanvasTool::Text,
            payload_json: format!("{{\"text\":\"{op_id}\"}}"),
            undone: false,
            created_ns: 777,
        })?;
    }
    assert!(store.undo_last_roam_canvas_op("global", "mira")?);
    let ops = store.list_roam_canvas_ops("global", 10)?;
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].op_id, "op-a");

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn redeem_onboarding_mask_ancestor_restore_and_lost_principals_invariants()
-> Result<(), Box<dyn std::error::Error>> {
    let store = KernelStore::open_in_memory()?;
    for (id, parent, kind) in [
        ("global", None, RoamPlaceKind::Global),
        ("gp", Some("global"), RoamPlaceKind::Project),
        ("p-mid", Some("gp"), RoamPlaceKind::Project),
        ("leaf", Some("p-mid"), RoamPlaceKind::Session),
        ("target", Some("global"), RoamPlaceKind::Project),
    ] {
        store.upsert_roam_place(
            &RoamPlaceDto {
                place_id: id.to_owned(),
                parent_id: parent.map(str::to_owned),
                kind,
                title: id.to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: 10,
            },
            10,
        )?;
    }

    // Redeem validation: empty slug/principal, None role, missing scope place.
    assert!(store.redeem_roam_invite("   ", "u1", "person", 20).is_err());
    assert!(
        store
            .redeem_roam_invite("slug-ok", "  ", "person", 20)
            .is_err()
    );
    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-none".to_owned(),
            slug: "slug-none".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::None,
            max_uses: 1,
            used_count: 0,
            expires_ns: 0,
            revoked_ns: None,
        },
        10,
    )?;
    assert!(
        store
            .redeem_roam_invite("slug-none", "u1", "person", 20)
            .is_err()
    );
    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-missing".to_owned(),
            slug: "slug-missing".to_owned(),
            scope_place_id: "does-not-exist".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Viewer,
            max_uses: 1,
            used_count: 0,
            expires_ns: 0,
            revoked_ns: None,
        },
        10,
    )?;
    assert!(
        store
            .redeem_roam_invite("slug-missing", "u1", "person", 20)
            .is_err()
    );

    // Non-expiring invite (expires_ns == 0) succeeds and never downgrades an Admin.
    store.set_roam_place_role("global", "boss", "person", RoamRole::Admin, 10)?;
    store.create_roam_invite(
        &RoamInviteDto {
            invite_id: "inv-forever".to_owned(),
            slug: "slug-forever".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Viewer,
            max_uses: 2,
            used_count: 0,
            expires_ns: 0,
            revoked_ns: None,
        },
        10,
    )?;
    let boss_resp = store.redeem_roam_invite(" slug-forever ", " boss ", "  ", 999_999)?;
    assert_eq!(boss_resp.principal_id, "boss");
    assert_eq!(boss_resp.role, RoamRole::Admin);
    assert_eq!(
        store.get_roam_place_role("global", "boss")?,
        RoamRole::Admin
    );
    let viewer_resp = store.redeem_roam_invite("slug-forever", "guest", "", 999_999)?;
    assert_eq!(viewer_resp.role, RoamRole::Viewer);

    // Onboarding mask strips high bits above 0x0FFF.
    store.upsert_roam_onboarding(
        &RoamOnboardingDto {
            profile_id: "p1".to_owned(),
            completed_mask: 0xFFFF_F005,
            current_step: 42,
            dismissed: false,
            reset: false,
            updated_ns: 10,
        },
        10,
    )?;
    let ob = store.get_roam_onboarding("p1")?;
    assert_eq!(ob.completed_mask, 0x0005);
    assert_eq!(ob.current_step, 11);

    // MovePreview lost_principals_count excludes None roles, principals kept on target,
    // and principals holding a direct role on the moved place itself.
    store.set_roam_place_role("p-mid", "lost-user", "person", RoamRole::Editor, 10)?;
    store.set_roam_place_role("p-mid", "shared-user", "person", RoamRole::Participant, 10)?;
    store.set_roam_place_role("p-mid", "direct-user", "person", RoamRole::Participant, 10)?;
    store.set_roam_place_role("p-mid", "revoked-user", "person", RoamRole::None, 10)?;
    store.set_roam_place_role("target", "shared-user", "person", RoamRole::Viewer, 10)?;
    store.set_roam_place_role("target", "revoked-user", "person", RoamRole::None, 10)?;
    store.set_roam_place_role("leaf", "direct-user", "person", RoamRole::Viewer, 10)?;
    let preview = store.move_roam_place("leaf", "target", true, 20)?;
    assert_eq!(preview.lost_principals_count, 1);

    // Ancestor archive check blocks moving or restoring leaf when grandparent is archived.
    assert_eq!(store.archive_roam_place_subtree("gp", false, 30)?, 3);
    assert!(store.move_roam_place("leaf", "target", true, 35).is_err());
    assert!(store.archive_roam_place_subtree("leaf", true, 40).is_err());

    // Duplicate insert_roam_inbox_request must fail closed without clobbering resolved items.
    let inbox_item = RoamInboxItemDto {
        request_id: "req-no-clobber".to_owned(),
        session_id: "s1".to_owned(),
        place_id: "global".to_owned(),
        kind: RoamRequestKind::Question,
        title: "Original".to_owned(),
        detail_json: "{}".to_owned(),
        status: "pending".to_owned(),
        created_ns: 10,
        resolved_ns: None,
    };
    store.insert_roam_inbox_request(&inbox_item, 10)?;
    assert_eq!(
        store
            .resolve_roam_inbox_request("req-no-clobber", "submitted", 20)?
            .map(|r| r.status),
        Some("submitted".to_owned())
    );
    assert!(store.insert_roam_inbox_request(&inbox_item, 30).is_err());
    let listed = store.list_roam_inbox_requests(20)?;
    assert_eq!(
        listed
            .iter()
            .find(|r| r.request_id == "req-no-clobber")
            .map(|r| r.status.as_str()),
        Some("submitted")
    );

    Ok(())
}

#[test]
fn latest_roam_handoff_returns_newest_handoff_per_session() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = std::env::temp_dir().join(format!("srx-roam-handoff-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp)?;
    let store = KernelStore::open_at(&tmp.join("srx-kernel.db"), 1_000)?;

    assert!(store.latest_roam_handoff_for_session("s1")?.is_none());
    assert!(store.latest_roam_handoff_for_session("   ")?.is_none());

    store.index_roam_message("m-user", "s1", "global", "user", "hello", 500)?;
    assert!(store.latest_roam_handoff_for_session("s1")?.is_none());

    store.index_roam_message("h-old", "s1", "global", "handoff", "older summary", 100)?;
    store.index_roam_message("h-new", "s1", "global", "handoff", "newer summary", 200)?;
    store.index_roam_message("h-other", "s2", "global", "handoff", "other session", 900)?;

    assert_eq!(
        store.latest_roam_handoff_for_session("s1")?,
        Some(("newer summary".to_owned(), 200))
    );
    assert_eq!(
        store.latest_roam_handoff_for_session("s2")?,
        Some(("other session".to_owned(), 900))
    );
    assert!(store.latest_roam_handoff_for_session("s3")?.is_none());

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
