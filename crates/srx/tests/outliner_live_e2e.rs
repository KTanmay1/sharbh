#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Live end-to-end CLI tests for `srx import logseq`, `srx journal`, and `srx notes`.

#[cfg(unix)]
mod unix_cli_outliner_live_e2e {
    use serde_json::Value;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(tag: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000_000;
        let dir = std::env::temp_dir().join(format!("srx-c16-{tag}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        TempDirGuard(dir)
    }

    fn find_bin(name: &str) -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        for ancestor in exe.ancestors() {
            let candidate = ancestor.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn seed_vault(root: &Path) {
        fs::create_dir_all(root.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        fs::create_dir_all(root.join("logseq")).unwrap_or_else(|e| panic!("mkdir logseq: {e}"));
        fs::create_dir_all(root.join("journals")).unwrap_or_else(|e| panic!("mkdir journals: {e}"));
        fs::create_dir_all(root.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        fs::write(root.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        fs::write(
            root.join("logseq/config.edn"),
            "{:preferred-format :markdown :custom.js \"alert(1)\" :view (fn [r] r)}\n",
        )
        .unwrap_or_else(|e| panic!("write config.edn: {e}"));
        fs::write(
            root.join("journals/2026_12_27.md"),
            "- TODO Ship Wave 16 #card\n  - See [[arch]]\n",
        )
        .unwrap_or_else(|e| panic!("write journal: {e}"));
        fs::write(
            root.join("pages/arch.md"),
            "- Architecture overview\n  - Back to [[2026_12_27]]\n",
        )
        .unwrap_or_else(|e| panic!("write arch.md: {e}"));
        fs::write(
            root.join("pages/spec.org"),
            "#+TITLE: Org Spec\n* TODO Draft [[file:arch.org]]\n",
        )
        .unwrap_or_else(|e| panic!("write spec.org: {e}"));
        fs::write(
            root.join("pages/repeat.md"),
            "- DOING Water plants\n  SCHEDULED: <2026-01-31 Sat +1m>\n",
        )
        .unwrap_or_else(|e| panic!("write repeat.md: {e}"));
        fs::write(
            root.join("pages/prose.md"),
            "Intro paragraph.\n\n- DOING Real task\n  SCHEDULED: <2026-01-31 Sat +1m>\n",
        )
        .unwrap_or_else(|e| panic!("write prose.md: {e}"));
    }

    fn run_srx_json(bin: &Path, args: &[&str]) -> Value {
        let out: Output = Command::new(bin)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("spawn srx {:?}: {e}", args));
        assert!(
            out.status.success(),
            "srx {:?} failed ({:?}):\nstdout={}\nstderr={}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("bad json for {:?}: {e}\nraw={stdout}", args))
    }

    #[test]
    fn live_srxd_cli_outliner_full_workflow() {
        let Some(srxd_bin) = find_bin("srxd") else {
            panic!("missing srxd binary; build srxd with --features srx-index");
        };
        let srx_bin = PathBuf::from(env!("CARGO_BIN_EXE_srx"));
        let state = temp_dir("state");
        let vault = temp_dir("vault");
        seed_vault(&vault.0);

        let state_s = state.0.to_string_lossy().into_owned();
        let vault_s = vault.0.to_string_lossy().into_owned();
        let cfg_edn = vault.0.join("logseq/config.edn");
        let cfg_s = cfg_edn.to_string_lossy().into_owned();

        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args(["--state-dir", &state_s, "--workspace", &vault_s])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );
        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        // 1. Passive logseq import
        let srx_cfg_dir = vault.0.join(".srx");
        let srx_cfg_s = srx_cfg_dir.to_string_lossy().into_owned();
        let imp = run_srx_json(
            &srx_bin,
            &[
                "import",
                "logseq",
                &cfg_s,
                "--apply",
                "--config-dir",
                &srx_cfg_s,
                "--json",
            ],
        );
        assert_eq!(imp["applied"], true, "{imp}");
        assert!(vault.0.join(".srx/logseq.toml").is_file());

        // 2. Journal open & append
        let j_open = run_srx_json(
            &srx_bin,
            &[
                "journal",
                "open",
                "--vault",
                &vault_s,
                "--date",
                "2026-12-27",
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(
            j_open["journal_rel_path"]
                .as_str()
                .is_some_and(|p| p.contains("2026_12_27")),
            "{j_open}"
        );
        let _j_app = run_srx_json(
            &srx_bin,
            &[
                "journal",
                "append",
                "Wave16 CLI bullet [[arch]]",
                "--vault",
                &vault_s,
                "--date",
                "2026-12-27",
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let disk_j = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read journal: {e}"));
        assert!(disk_j.contains("Wave16 CLI bullet [[arch]]"), "{disk_j}");

        // 3. Status, list, read, backlinks, neighbors
        let status = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "status",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(status["page_count"].as_u64().unwrap_or(0) >= 3, "{status}");

        let list = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "list",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let pages = list["pages"].as_array().cloned().unwrap_or_default();
        assert!(pages.iter().any(|p| p["slug"] == "arch"), "{list}");
        assert!(pages.iter().any(|p| p["slug"] == "2026_12_27"), "{list}");
        assert!(pages.iter().any(|p| p["slug"] == "spec"), "{list}");

        // Use the `[[page]]` ref form so the resolver returns the page, not a block.
        let read = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "read",
                "[[arch]]",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert_eq!(read["target"]["slug"], "arch", "{read}");
        let bl = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "backlinks",
                "arch",
                "--unlinked",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(bl["hits"].as_array().is_some_and(|h| !h.is_empty()), "{bl}");
        let nb = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "neighbors",
                "arch",
                "--depth",
                "2",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(
            nb["nodes"].as_array().is_some_and(|n| !n.is_empty()),
            "{nb}"
        );

        // 4. Flat query, toggle-task, datalog
        let q = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "query",
                "{{query (task TODO)}}",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(q["rows"].as_array().is_some_and(|r| !r.is_empty()), "{q}");

        let _tog = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "toggle-task",
                "journals/2026_12_27.md",
                "0",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let disk_after_tog = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read journal after toggle: {e}"));
        assert!(
            disk_after_tog.contains("DOING Ship Wave 16"),
            "{disk_after_tog}"
        );

        // Repeating task: completing it advances the date and resets the marker.
        let _tog_repeat = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "toggle-task",
                "pages/repeat.md",
                "0",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let disk_after_repeat = fs::read_to_string(vault.0.join("pages/repeat.md"))
            .unwrap_or_else(|e| panic!("read repeat.md after toggle: {e}"));
        assert_eq!(
            disk_after_repeat, "- TODO Water plants\n  SCHEDULED: <2026-02-28 Sat +1m>\n",
            "repeating toggle-task must advance the date and reset the marker"
        );

        // Prose before the first task: index 0 is the first bullet, not the prose.
        // The command must advance the real task and leave the prose line intact.
        let _tog_prose = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "toggle-task",
                "pages/prose.md",
                "0",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let disk_after_prose = fs::read_to_string(vault.0.join("pages/prose.md"))
            .unwrap_or_else(|e| panic!("read prose.md after toggle: {e}"));
        assert_eq!(
            disk_after_prose,
            "Intro paragraph.\n\n- TODO Real task\n  SCHEDULED: <2026-02-28 Sat +1m>\n",
            "toggle-task must not write into the prose line"
        );

        let dl = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "datalog",
                "#+BEGIN_QUERY {:query [:find ?b :where [?b :block/marker \"DOING\"]]} #+END_QUERY",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(dl["rows"].as_array().is_some_and(|r| !r.is_empty()), "{dl}");

        // 5. SRS due & review
        let srs_due = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "srs",
                "due",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let block_id = srs_due["cards"][0]["block_id"].as_i64().unwrap_or(0);
        assert!(block_id > 0, "{srs_due}");
        let bid_s = block_id.to_string();
        let srs_rev = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "srs",
                "review",
                &bid_s,
                "good",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(
            srs_rev["card"]["repetitions"].as_u64().unwrap_or(0) >= 1,
            "{srs_rev}"
        );

        // 6. Graph, whiteboard, PDF sidecar
        let graph = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "graph",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert!(
            graph["nodes"].as_array().is_some_and(|n| n.len() >= 2),
            "{graph}"
        );

        let _wb_add = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "whiteboard",
                "add",
                "arch",
                "--kind",
                "rect",
                "--label",
                "CliBox",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let wb_load = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "whiteboard",
                "load",
                "arch",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert_eq!(wb_load["exists"], true, "{wb_load}");
        assert!(
            wb_load["yaml_body"]
                .as_str()
                .is_some_and(|y| y.contains("CliBox")),
            "{wb_load}"
        );

        let _pdf_add = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "pdf",
                "add",
                "paper",
                "--page",
                "1",
                "--kind",
                "highlight",
                "--note",
                "CliNote",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        let pdf_list = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "pdf",
                "list",
                "paper",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert_eq!(pdf_list["exists"], true, "{pdf_list}");
        assert!(
            pdf_list["yaml_body"]
                .as_str()
                .is_some_and(|y| y.contains("CliNote")),
            "{pdf_list}"
        );

        // Wave 19: srx notes template list & apply against live srxd.
        fs::write(
            vault.0.join("pages/templates.md"),
            "- Standup\n  template:: standup\n  template-including-parent:: false\n  - Daily plan <% today %>\n  - Risks\n",
        )
        .unwrap_or_else(|e| panic!("write templates.md: {e}"));
        let tpl_list = run_srx_json(
            &srx_bin,
            &["notes", "template", "list", "--vault", &vault_s, "--json"],
        );
        assert!(
            tpl_list["templates"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|t| t["name"] == "standup")),
            "{tpl_list}"
        );
        let tpl_apply = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "template",
                "apply",
                "standup",
                "--path",
                "journals/2026_12_27.md",
                "--vault",
                &vault_s,
                "--state-dir",
                &state_s,
                "--json",
            ],
        );
        assert_eq!(tpl_apply["conflict"], false, "{tpl_apply}");
        assert_eq!(tpl_apply["lines_inserted"], 2, "{tpl_apply}");
        let disk_after_tpl = fs::read_to_string(vault.0.join("journals/2026_12_27.md"))
            .unwrap_or_else(|e| panic!("read after template apply: {e}"));
        assert!(disk_after_tpl.contains("Daily plan [["), "{disk_after_tpl}");
        assert!(disk_after_tpl.contains("Risks"), "{disk_after_tpl}");

        // Wave 21: srx notes home & favorites list|toggle.
        fs::write(
            vault.0.join(".srx/logseq.toml"),
            "[outliner]\ndefault_home = \"arch\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));
        let home_json = run_srx_json(&srx_bin, &["notes", "home", "--vault", &vault_s, "--json"]);
        assert_eq!(home_json["default_home"], "arch", "{home_json}");
        assert_eq!(home_json["rel_path"], "pages/arch.md", "{home_json}");
        assert_eq!(home_json["exists"], true, "{home_json}");

        let fav_add = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "favorites",
                "toggle",
                "arch",
                "--vault",
                &vault_s,
                "--json",
            ],
        );
        assert_eq!(fav_add["added"], true, "{fav_add}");
        let fav_list = run_srx_json(
            &srx_bin,
            &["notes", "favorites", "list", "--vault", &vault_s, "--json"],
        );
        assert!(
            fav_list["favorites"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v == "arch")),
            "{fav_list}"
        );
        let fav_rem = run_srx_json(
            &srx_bin,
            &[
                "notes",
                "favorites",
                "toggle",
                "arch",
                "--vault",
                &vault_s,
                "--json",
            ],
        );
        assert_eq!(fav_rem["added"], false, "{fav_rem}");
    }
}
