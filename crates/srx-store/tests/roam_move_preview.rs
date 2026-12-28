//! Regression tests for `move_roam_place` `MovePreview` inherited-Thing loss.
//!
//! The preview must diff the full ancestor inheritance chain, not only the
//! immediate old parent (`srx-kit::roam::resolve_inherited_things` parity).

use rusqlite::Connection;
use srx_proto::{RoamInheritMode, RoamPlaceDto, RoamPlaceKind, RoamThingDto, RoamThingKind};
use srx_store::{
    KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V3_DDL,
    KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL, KERNEL_V9_DDL,
    KERNEL_V10_DDL, KERNEL_V11_DDL, KERNEL_V11_USER_VERSION, KernelStore,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fresh_store() -> Result<KernelStore, Box<dyn std::error::Error>> {
    let tmp = std::env::temp_dir().join(format!("srx-roam-move-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp)?;
    let db_path = tmp.join("srx-kernel.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\nPRAGMA user_version = {KERNEL_V11_USER_VERSION};"
        ))?;
    }
    Ok(KernelStore::open_at(&db_path, 1_000)?)
}

fn place(store: &KernelStore, id: &str, parent: Option<&str>, inherit: bool) -> TestResult {
    let kind = if id == "global" {
        RoamPlaceKind::Global
    } else {
        RoamPlaceKind::Project
    };
    store.upsert_roam_place(
        &RoamPlaceDto {
            place_id: id.to_owned(),
            parent_id: parent.map(str::to_owned),
            kind,
            title: id.to_owned(),
            private_flag: false,
            inherit_things: inherit,
            pinned: false,
            archived: false,
            updated_ns: 100,
        },
        100,
    )?;
    Ok(())
}

fn thing(
    store: &KernelStore,
    id: &str,
    place_id: &str,
    title: &str,
    mode: RoamInheritMode,
) -> TestResult {
    store.upsert_roam_thing(
        &RoamThingDto {
            thing_id: id.to_owned(),
            place_id: place_id.to_owned(),
            kind: RoamThingKind::Instructions,
            inherit_mode: mode,
            title: title.to_owned(),
            payload_json: "{}".to_owned(),
            updated_ns: 100,
        },
        100,
    )?;
    Ok(())
}

// global -> mid("Mid Rules") -> sub -> leaf, plus other (child of global holding "Global Rules").
fn build_deep_tree(store: &KernelStore) -> TestResult {
    place(store, "global", None, true)?;
    place(store, "mid", Some("global"), true)?;
    place(store, "sub", Some("mid"), true)?;
    place(store, "leaf", Some("sub"), true)?;
    place(store, "other", Some("global"), true)?;
    thing(
        store,
        "t-global",
        "global",
        "Global Rules",
        RoamInheritMode::Inherit,
    )?;
    thing(store, "t-mid", "mid", "Mid Rules", RoamInheritMode::Inherit)?;
    Ok(())
}

#[test]
fn grandparent_thing_is_lost_and_shared_ancestor_is_kept() -> TestResult {
    let store = fresh_store()?;
    build_deep_tree(&store)?;
    let preview = store.move_roam_place("leaf", "other", true, 200)?;
    assert_eq!(
        preview.lost_inherited_things,
        vec!["Mid Rules".to_owned()],
        "leaf loses the grandparent Thing but keeps the shared-ancestor Thing"
    );
    assert!(
        !preview
            .lost_inherited_things
            .contains(&"Global Rules".to_owned()),
        "Global Rules stays inherited through the shared ancestor"
    );
    Ok(())
}

#[test]
fn override_and_disable_resolve_without_false_loss() -> TestResult {
    let store = fresh_store()?;
    place(&store, "global", None, true)?;
    place(&store, "mid", Some("global"), true)?;
    place(&store, "sub", Some("mid"), true)?;
    place(&store, "leaf", Some("sub"), true)?;
    place(&store, "other", Some("global"), true)?;
    // global grants "Rules" and "Legacy"; mid overrides "Rules"; sub disables "Legacy".
    thing(
        &store,
        "g-rules",
        "global",
        "Rules",
        RoamInheritMode::Inherit,
    )?;
    thing(
        &store,
        "g-legacy",
        "global",
        "Legacy",
        RoamInheritMode::Inherit,
    )?;
    thing(
        &store,
        "m-rules",
        "mid",
        "Rules",
        RoamInheritMode::OverrideHere,
    )?;
    thing(
        &store,
        "s-legacy",
        "sub",
        "Legacy",
        RoamInheritMode::DisableHere,
    )?;
    let preview = store.move_roam_place("leaf", "other", true, 200)?;
    assert!(
        preview.lost_inherited_things.is_empty(),
        "target still grants Rules; Legacy was disabled, not inherited; got {:?}",
        preview.lost_inherited_things
    );
    Ok(())
}

#[test]
fn barrier_blocks_ancestor_inheritance() -> TestResult {
    let store = fresh_store()?;
    place(&store, "global", None, true)?;
    place(&store, "mid", Some("global"), true)?;
    place(&store, "wall", Some("mid"), false)?; // barrier: does not inherit from mid/global
    place(&store, "leaf", Some("wall"), true)?;
    place(&store, "other", Some("global"), true)?;
    thing(&store, "g-top", "global", "Top", RoamInheritMode::Inherit)?;
    thing(&store, "m-mid", "mid", "Mid", RoamInheritMode::Inherit)?;
    thing(&store, "w-wall", "wall", "Wall", RoamInheritMode::Inherit)?;
    let preview = store.move_roam_place("leaf", "other", true, 200)?;
    assert_eq!(
        preview.lost_inherited_things,
        vec!["Wall".to_owned()],
        "the barrier blocks Mid and Top, so only Wall is lost"
    );
    Ok(())
}

#[test]
fn barrier_on_moved_place_loses_nothing() -> TestResult {
    let store = fresh_store()?;
    place(&store, "global", None, true)?;
    place(&store, "mid", Some("global"), true)?;
    place(&store, "isolated", Some("mid"), false)?; // moved place inherits nothing
    place(&store, "other", Some("global"), true)?;
    thing(&store, "g-top", "global", "Top", RoamInheritMode::Inherit)?;
    thing(&store, "m-mid", "mid", "Mid", RoamInheritMode::Inherit)?;
    let preview = store.move_roam_place("isolated", "other", true, 200)?;
    assert!(
        preview.lost_inherited_things.is_empty(),
        "an inherit_things=false place inherits nothing, so it loses nothing; got {:?}",
        preview.lost_inherited_things
    );
    Ok(())
}

#[test]
fn move_within_same_parent_loses_nothing() -> TestResult {
    let store = fresh_store()?;
    build_deep_tree(&store)?;
    let preview = store.move_roam_place("leaf", "sub", true, 200)?;
    assert!(
        preview.lost_inherited_things.is_empty(),
        "a no-op move keeps the same chain; got {:?}",
        preview.lost_inherited_things
    );
    Ok(())
}

#[test]
fn dry_run_and_real_move_report_same_lost_list() -> TestResult {
    let store = fresh_store()?;
    build_deep_tree(&store)?;
    let dry = store.move_roam_place("leaf", "other", true, 200)?;
    let real = store.move_roam_place("leaf", "other", false, 210)?;
    assert!(!dry.moved);
    assert!(real.moved);
    assert_eq!(
        dry.lost_inherited_things, real.lost_inherited_things,
        "dry-run and real move report the identical lost list"
    );
    assert_eq!(dry.lost_inherited_things, vec!["Mid Rules".to_owned()]);
    Ok(())
}

#[test]
fn disabled_source_thing_is_not_reported_lost() -> TestResult {
    let store = fresh_store()?;
    place(&store, "global", None, true)?;
    place(&store, "mid", Some("global"), true)?;
    place(&store, "sub", Some("mid"), true)?;
    place(&store, "leaf", Some("sub"), true)?;
    place(&store, "other", Some("global"), true)?;
    // mid grants "Legacy"; sub disables it before leaf inherits it.
    thing(
        &store,
        "m-legacy",
        "mid",
        "Legacy",
        RoamInheritMode::Inherit,
    )?;
    thing(
        &store,
        "s-legacy",
        "sub",
        "Legacy",
        RoamInheritMode::DisableHere,
    )?;
    let preview = store.move_roam_place("leaf", "other", true, 200)?;
    assert!(
        preview.lost_inherited_things.is_empty(),
        "sub disabled Legacy, so leaf never inherited it; got {:?}",
        preview.lost_inherited_things
    );
    Ok(())
}

#[test]
fn target_disables_inherited_thing_reports_lost() -> TestResult {
    let store = fresh_store()?;
    place(&store, "global", None, true)?;
    place(&store, "mid", Some("global"), true)?;
    place(&store, "sub", Some("mid"), true)?;
    place(&store, "leaf", Some("sub"), true)?;
    place(&store, "other", Some("global"), true)?;
    // global grants "Rules"; the target "other" disables it.
    thing(
        &store,
        "g-rules",
        "global",
        "Rules",
        RoamInheritMode::Inherit,
    )?;
    thing(
        &store,
        "o-rules",
        "other",
        "Rules",
        RoamInheritMode::DisableHere,
    )?;
    let preview = store.move_roam_place("leaf", "other", true, 200)?;
    assert_eq!(
        preview.lost_inherited_things,
        vec!["Rules".to_owned()],
        "the target disables Rules, so leaf loses it after the move"
    );
    Ok(())
}

#[test]
fn target_replaces_key_is_not_reported_lost() -> TestResult {
    let store = fresh_store()?;
    place(&store, "global", None, true)?;
    place(&store, "mid", Some("global"), true)?;
    place(&store, "leaf", Some("mid"), true)?;
    place(&store, "other", Some("global"), true)?;
    // mid and other each grant their own "Rules"; leaf moves from mid to other.
    thing(&store, "m-rules", "mid", "Rules", RoamInheritMode::Inherit)?;
    thing(
        &store,
        "o-rules",
        "other",
        "Rules",
        RoamInheritMode::Inherit,
    )?;
    let preview = store.move_roam_place("leaf", "other", true, 200)?;
    assert!(
        preview.lost_inherited_things.is_empty(),
        "the target grants its own Rules, so the key is not lost; got {:?}",
        preview.lost_inherited_things
    );
    Ok(())
}
