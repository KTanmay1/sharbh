//! Records the real tool-call chat events of a scripted ACP stdio program.
//!
//! The scripted JSON-RPC lines below are the stdout of an external ACP CLI. Each line goes through
//! the production `translate_acp_jsonrpc_line` path, so the recorded events are exactly what srxd
//! forwards onto the `"chat"` topic. The desktop drain test in `srx-ui` consumes this fixture
//! verbatim. Set `SRX_RECORD_FIXTURE=1` to regenerate the fixture after an intentional change.

use srx_agent::{MemoryCasStore, translate_acp_jsonrpc_line};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../srx-ui/src/gpui/testdata/acp_tool_events.jsonl"
);

#[tokio::test]
async fn records_scripted_acp_tool_events_for_the_desktop_drain() {
    let huge = "x".repeat(5_000);
    let lines: Vec<String> = vec![
        r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"c1","name":"read_file","args_preview":"path=hello.txt"}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"tool/output","params":{"call_id":"c1","output":"ok: 2 lines read"}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"tool/done","params":{"call_id":"c1","ok":true}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"c2","name":"read_file","args_preview":"path=other.txt"}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"c3","name":"grep","args_preview":"q=TODO"}}"#.to_owned(),
        format!(r#"{{"jsonrpc":"2.0","method":"tool/output","params":{{"call_id":"c2","output":"{huge}"}}}}"#),
        r#"{"jsonrpc":"2.0","method":"tool/done","params":{"call_id":"c2","ok":false}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"turn/cancelled","params":{}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"turn/error","params":{"code":"boom","message":"backend crashed"}}"#.to_owned(),
    ];

    let cas = MemoryCasStore::new();
    let mut recorded = String::new();
    for (i, line) in lines.iter().enumerate() {
        let ev = translate_acp_jsonrpc_line(line, "s-acp", "t-acp", i as u64, &cas)
            .await
            .unwrap_or_else(|e| panic!("translate line {i}: {e}"))
            .unwrap_or_else(|| panic!("line {i} produced no event"));
        let json = serde_json::to_string(&ev).unwrap_or_else(|e| panic!("serialize {i}: {e}"));
        println!("REC[{i}] {json}");
        recorded.push_str(&json);
        recorded.push('\n');
    }

    if std::env::var("SRX_RECORD_FIXTURE").is_ok() {
        std::fs::write(FIXTURE, &recorded).unwrap_or_else(|e| panic!("write fixture: {e}"));
        return;
    }

    let committed =
        std::fs::read_to_string(FIXTURE).unwrap_or_else(|e| panic!("read fixture: {e}"));
    assert_eq!(
        recorded, committed,
        "acp_worker output drifted from the committed desktop fixture; rerun with SRX_RECORD_FIXTURE=1",
    );
}

const FIXTURE_TURNS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../srx-ui/src/gpui/testdata/acp_tool_events_turns.jsonl"
);

/// Records a program that re-uses a call id across turns, sends an empty id, and completes a turn
/// with no `tool/done`. These are the events that the desktop drain's multi-turn tests consume.
#[tokio::test]
async fn records_multi_turn_acp_tool_events_for_the_desktop_drain() {
    // Each tuple is (turn_id, json-rpc line). An outside program sets the ids; there is no rule
    // that a call id is unique across turns, and a program may send an empty id or no `tool/done`.
    let lines: Vec<(&str, String)> = vec![
        ("t1", r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"c1","name":"read_file","args_preview":"path=one.txt"}}"#.to_owned()),
        ("t1", r#"{"jsonrpc":"2.0","method":"tool/output","params":{"call_id":"c1","output":"lines of turn one"}}"#.to_owned()),
        ("t1", r#"{"jsonrpc":"2.0","method":"tool/done","params":{"call_id":"c1","ok":true}}"#.to_owned()),
        ("t1", r#"{"jsonrpc":"2.0","method":"turn/completed","params":{}}"#.to_owned()),
        ("t2", r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"c1","name":"write_file","args_preview":"path=two.txt"}}"#.to_owned()),
        ("t2", r#"{"jsonrpc":"2.0","method":"tool/output","params":{"call_id":"c1","output":"bytes of turn two"}}"#.to_owned()),
        ("t2", r#"{"jsonrpc":"2.0","method":"tool/done","params":{"call_id":"c1","ok":true}}"#.to_owned()),
        ("t2", r#"{"jsonrpc":"2.0","method":"turn/completed","params":{}}"#.to_owned()),
        ("t3", r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"","name":"cat","args_preview":"path=three.txt"}}"#.to_owned()),
        ("t3", r#"{"jsonrpc":"2.0","method":"tool/output","params":{"call_id":"","output":"empty-id output"}}"#.to_owned()),
        ("t3", r#"{"jsonrpc":"2.0","method":"tool/done","params":{"call_id":"","ok":true}}"#.to_owned()),
        ("t3", r#"{"jsonrpc":"2.0","method":"turn/completed","params":{}}"#.to_owned()),
        ("t4", r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"c9","name":"sleeptool","args_preview":"secs=600"}}"#.to_owned()),
        ("t4", r#"{"jsonrpc":"2.0","method":"turn/completed","params":{}}"#.to_owned()),
        ("t5", r#"{"jsonrpc":"2.0","method":"tool/start","params":{"call_id":"c8","name":"fetchtool","args_preview":"url=example"}}"#.to_owned()),
        ("t5", r#"{"jsonrpc":"2.0","method":"tool/output","params":{"call_id":"c8","output":"partial bytes"}}"#.to_owned()),
        ("t5", r#"{"jsonrpc":"2.0","method":"turn/completed","params":{}}"#.to_owned()),
    ];

    let cas = MemoryCasStore::new();
    let mut recorded = String::new();
    for (i, (turn_id, line)) in lines.iter().enumerate() {
        let ev = translate_acp_jsonrpc_line(line, "s-acp", turn_id, i as u64, &cas)
            .await
            .unwrap_or_else(|e| panic!("translate line {i}: {e}"))
            .unwrap_or_else(|| panic!("line {i} produced no event"));
        let json = serde_json::to_string(&ev).unwrap_or_else(|e| panic!("serialize {i}: {e}"));
        println!("REC[{i}] {json}");
        recorded.push_str(&json);
        recorded.push('\n');
    }

    if std::env::var("SRX_RECORD_FIXTURE").is_ok() {
        std::fs::write(FIXTURE_TURNS, &recorded).unwrap_or_else(|e| panic!("write fixture: {e}"));
        return;
    }

    let committed =
        std::fs::read_to_string(FIXTURE_TURNS).unwrap_or_else(|e| panic!("read fixture: {e}"));
    assert_eq!(
        recorded, committed,
        "acp_worker output drifted from the committed multi-turn fixture; rerun with SRX_RECORD_FIXTURE=1",
    );
}
