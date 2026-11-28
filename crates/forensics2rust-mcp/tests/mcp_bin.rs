#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::tempdir;

fn mcp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_forensics2rust-mcp"))
}

#[test]
fn standalone_mcp_binary_supports_tools_dry_run_only_and_stdio_roundtrip() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("Report.wer"),
        "Version=1\r\nEventType=APPCRASH\r\nAppName=notepad.exe\r\nAppPath=C:\\Windows\\System32\\notepad.exe\r\n",
    )
    .unwrap();

    // 1. --tools works cleanly with default, --dry-run-only, and --allow-mutating
    for flags in [
        vec!["--tools"],
        vec!["--tools", "--dry-run-only"],
        vec!["--tools", "--allow-mutating"],
        vec!["--tools", "--allow-mutating", "--dry-run-only"],
    ] {
        let out = Command::new(mcp_bin()).args(&flags).output().unwrap();
        assert!(
            out.status.success(),
            "flags={flags:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let tools: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(tools.len(), 45);
        for tool in &tools {
            assert_eq!(tool["annotations"]["readOnlyHint"], json!(true));
            assert_eq!(tool["annotations"]["destructiveHint"], json!(false));
        }
    }

    // 2. Live stdio JSON-RPC 2.0 round-trip with --source and --dry-run-only
    let mut child = Command::new(mcp_bin())
        .args(["--dry-run-only", "--source"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "crash.wer",
                    "arguments": { "filter": "app_name == 'notepad.exe'", "limit": 1 }
                }
            })
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    drop(child.stdin.take());

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut responses = Vec::new();
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        if !line.trim().is_empty() {
            responses.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        line.clear();
    }

    let status = child.wait().unwrap();
    assert!(status.success());
    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "forensics2rust-mcp");
    assert_eq!(responses[1]["result"]["tools"].as_array().unwrap().len(), 45);
    assert_eq!(responses[2]["result"]["isError"], json!(false));
    let payload: Value = serde_json::from_str(responses[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["returned_rows"], 1);
}
