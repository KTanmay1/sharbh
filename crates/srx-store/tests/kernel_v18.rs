#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Tier 1 migration and invariant tests for `KERNEL_V18_USER_VERSION = 18` (`S-05`, `Q3`).

use rusqlite::{Connection, OpenFlags};
use srx_kernel::{ConfigLayer, KernelError};
use srx_store::{
    KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
    KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL,
    KERNEL_V9_DDL, KERNEL_V10_DDL, KERNEL_V11_DDL, KERNEL_V12_DDL, KERNEL_V13_DDL, KERNEL_V14_DDL,
    KERNEL_V15_DDL, KERNEL_V16_DDL, KERNEL_V17_DDL, KERNEL_V17_USER_VERSION,
    KERNEL_V26_TABLE_COUNT, KERNEL_V26_USER_VERSION, KernelStore, migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn fresh_v18_schema_and_idempotent_user_global_ack() -> TestResult {
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V26_USER_VERSION);
    let store = KernelStore::open_in_memory()?;
    assert_eq!(store.user_version()?, KERNEL_V26_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V26_TABLE_COUNT);

    assert_eq!(
        store.get_best_effort_acknowledgment("dev-mac", "macos")?,
        None
    );

    let first = store.record_best_effort_acknowledgment(
        "dev-mac",
        "macos",
        "macos-seatbelt",
        1_700_000_000_000,
        ConfigLayer::UserGlobal,
    )?;
    assert_eq!(first.host_id, "dev-mac");
    assert_eq!(first.os, "macos");
    assert_eq!(first.egress_tier, "BestEffort");
    assert_eq!(first.backend_id, "macos-seatbelt");
    assert_eq!(first.acknowledged_ns, 1_700_000_000_000);
    assert_eq!(first.scope, "UserGlobal");

    // Second write preserves the original one-time timestamp.
    let second = store.record_best_effort_acknowledgment(
        "dev-mac",
        "macos",
        "macos-seatbelt-v2",
        1_700_000_999_000,
        ConfigLayer::UserGlobal,
    )?;
    assert_eq!(second, first);
    assert_eq!(
        store.get_best_effort_acknowledgment("dev-mac", "macos")?,
        Some(first)
    );
    Ok(())
}

#[test]
fn rejects_non_user_global_layers_and_invalid_fields() -> TestResult {
    let store = KernelStore::open_in_memory()?;
    for bad_layer in [
        ConfigLayer::BuiltIn,
        ConfigLayer::TrustedRepoHead,
        ConfigLayer::Cli,
        ConfigLayer::OrgMdm,
    ] {
        let err = store.record_best_effort_acknowledgment(
            "dev-mac",
            "macos",
            "macos-seatbelt",
            100,
            bad_layer,
        );
        assert!(
            matches!(err, Err(KernelError::ConfigWeakenDenied(_))),
            "expected ConfigWeakenDenied for layer {bad_layer:?}, got {err:?}"
        );
    }

    assert!(matches!(
        store.record_best_effort_acknowledgment(
            "",
            "macos",
            "macos-seatbelt",
            100,
            ConfigLayer::UserGlobal
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
    assert!(matches!(
        store.record_best_effort_acknowledgment(
            "bad\u{202E}host",
            "macos",
            "macos-seatbelt",
            100,
            ConfigLayer::UserGlobal
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
    assert!(matches!(
        store.record_best_effort_acknowledgment(
            &"h".repeat(256),
            "macos",
            "macos-seatbelt",
            100,
            ConfigLayer::UserGlobal
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
    assert!(matches!(
        store.record_best_effort_acknowledgment(
            "dev-mac",
            "macos",
            "macos-seatbelt",
            0,
            ConfigLayer::UserGlobal
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
    assert!(matches!(
        store.record_best_effort_acknowledgment(
            "dev-mac",
            "macos",
            "macos-seatbelt",
            -5,
            ConfigLayer::UserGlobal
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
    Ok(())
}

#[test]
fn v17_to_v18_migration_creates_backup_and_read_only_v17_returns_none() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-kernel-v18-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n{KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\n{KERNEL_V17_DDL}\nPRAGMA user_version = {KERNEL_V17_USER_VERSION};"
        ))?;
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('v17_marker', 'keep-v17')",
            [],
        )?;
    }

    // Pre-v18 read-only open returns Ok(None) cleanly without failing or migrating.
    let ro_v17 = KernelStore::open_read_only(&db_path)?;
    assert_eq!(ro_v17.user_version()?, KERNEL_V17_USER_VERSION);
    assert_eq!(
        ro_v17.get_best_effort_acknowledgment("dev-mac", "macos")?,
        None
    );
    drop(ro_v17);

    // Normal open migrates v17 -> v18 and preserves v17 data.
    let store = KernelStore::open(&db_path)?;
    assert_eq!(store.user_version()?, KERNEL_V26_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V26_TABLE_COUNT);
    assert!(migration_backup_path_for(&db_path, KERNEL_V26_USER_VERSION).exists());

    let saved = store.record_best_effort_acknowledgment(
        "dev-mac",
        "macos",
        "macos-seatbelt",
        42_000,
        ConfigLayer::UserGlobal,
    )?;
    drop(store);

    let ro_v18 = KernelStore::open_read_only(&db_path)?;
    assert_eq!(
        ro_v18.get_best_effort_acknowledgment("dev-mac", "macos")?,
        Some(saved)
    );
    drop(ro_v18);

    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let marker: String = conn.query_row(
        "SELECT value FROM schema_meta WHERE key = 'v17_marker'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(marker, "keep-v17");
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
