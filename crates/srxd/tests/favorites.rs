//! A page delete must not break a favorite with a comma in its name.

#![forbid(unsafe_code)]

use srx_proto::OutlinerDeletePageReq;
use srxd::{DaemonConfig, DaemonRuntime};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Deletes the page `name` from a new vault. Returns the `favorites` line after the delete.
fn delete(name: &str, favorites: &str) -> Result<String, Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("srxd-favorites-{}", Uuid::now_v7()));
    let vault = root.join("vault");
    let config = vault.join(".srx/logseq.toml");
    let page = format!("pages/{name}.md");
    let text = "- Body\n";
    fs::create_dir_all(vault.join(".srx"))?;
    fs::create_dir_all(vault.join("pages"))?;
    fs::write(vault.join(".srx/vault.toml"), "version = 1\n")?;
    fs::write(&config, format!("[outliner]\nfavorites = {favorites}\n"))?;
    fs::write(vault.join(&page), text)?;

    let daemon = DaemonRuntime::open(DaemonConfig::zero_config(root.join("state"), vault.clone()))?;
    let reply = daemon.handle_outliner_delete_page(OutlinerDeletePageReq {
        vault_root: vault.to_string_lossy().into_owned(),
        rel_path: page,
        expected_blake3: *blake3::hash(text.as_bytes()).as_bytes(),
        confirm_title: name.to_owned(),
    })?;
    assert!(reply.deleted, "{:?}", reply.diagnostic);

    let saved = fs::read_to_string(config)?;
    drop(daemon);
    fs::remove_dir_all(root)?;
    Ok(saved.replace("[outliner]\n", "").trim_end().to_owned())
}

#[test]
fn a_page_delete_keeps_a_favorite_with_the_same_word_after_a_comma() -> TestResult {
    assert_eq!(
        delete("2026", r#"["Dec 31st, 2026", "2026", "Roadmap"]"#)?,
        r#"favorites = ["Dec 31st, 2026", "Roadmap"]"#
    );
    Ok(())
}

#[test]
fn a_page_delete_removes_a_favorite_with_a_comma() -> TestResult {
    assert_eq!(
        delete("Dec 31st, 2026", r#"["Dec 31st, 2026", "Roadmap"]"#)?,
        r#"favorites = ["Roadmap"]"#
    );
    Ok(())
}

/// The apps read this line without a TOML parser. A name with quotes in it is a different name.
#[test]
fn a_page_delete_keeps_the_text_of_the_other_favorites() -> TestResult {
    assert_eq!(
        delete(
            "Roadmap",
            r#"["say \"hi, you\"", "Roadmap", 'c, d', '"Roadmap"']"#
        )?,
        r#"favorites = ["say \"hi, you\"", 'c, d', '"Roadmap"']"#
    );
    Ok(())
}

/// A list without quotes is not valid TOML, but `srxd` always accepted it.
#[test]
fn a_page_delete_accepts_a_list_without_quotes() -> TestResult {
    assert_eq!(
        delete("Roadmap", "[Architecture, Roadmap, Bob's page]")?,
        "favorites = [Architecture, Bob's page]"
    );
    Ok(())
}
