//! `matrix-mcp inspect-store` as an operator runs it: the real binary, its
//! exit status, and several copies of it at once.
//!
//! These run the built binary rather than a function because the two things
//! they pin are properties of the process: whether a refusal reaches the exit
//! status a preflight script reads, and whether two processes opening one
//! store coordinate. Every store here is a copy of the matrix-sdk 0.17
//! fixture in a temp directory; the checked-in fixture is never opened.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The test pepper the fixture was written with (`manifest.json`). Test-only.
const PEPPER: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
// Fixture-bound, see DEV_A below.
const MXID: &str = "@julian:example.org";
// Fixture-bound: these device IDs (and `MXID`) are baked into the
// encrypted stores under `tests/fixtures/sdk-0.17-store`. Renaming them
// means regenerating that fixture with `generate.rs.txt`.
const DEV_A: &str = "HERMESHONOKA-MCP01";
const DEV_B: &str = "HERMESLUCY-MCP01";
/// Name of the file recording which MAS subject a store belongs to.
const SUBJECT_FILE: &str = "matrix-mcp-subject";

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sdk-0.17-store")
}

fn manifest() -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(fixture().join("manifest.json")).unwrap()).unwrap()
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// A copy of the fixture's store root, and the copy's legacy directory.
fn store_copy() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    copy_tree(&fixture().join("store"), &root);
    let legacy = tmp
        .path()
        .join(manifest()["legacy"]["dir"].as_str().unwrap());
    (tmp, root, legacy)
}

fn inspect_command(root: &Path, pepper: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_matrix-mcp"));
    cmd.arg("inspect-store")
        .args(args)
        .env_clear()
        .env("MATRIX_MCP_STORE_DIR", root)
        .env("MATRIX_MCP_STORE_PEPPER", pepper);
    cmd
}

fn inspect(root: &Path, pepper: &str, args: &[&str]) -> Output {
    inspect_command(root, pepper, args).output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn all_output(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn a_clean_inspection_exits_zero() {
    let (_tmp, root, legacy) = store_copy();
    // The operator has recorded who owns each existing store.
    std::fs::write(legacy.join(SUBJECT_FILE), "01JDEVASUBJECT\n").unwrap();
    let device_dir = root
        .parent()
        .unwrap()
        .join(manifest()["device_store"]["dir"].as_str().unwrap());
    std::fs::write(device_dir.join(SUBJECT_FILE), "01JDEVBSUBJECT\n").unwrap();

    let out = inspect(&root, PEPPER, &[MXID, DEV_A, DEV_B, "SOMEONENEW"]);
    let text = stdout(&out);
    assert!(out.status.success(), "{}", all_output(&out));
    assert!(text.contains("legacy owner: HERMESHONOKA-MCP01"), "{text}");
    assert!(!text.contains("REFUSED"), "{text}");
}

#[test]
fn an_unreadable_store_is_refused_with_a_nonzero_exit() {
    // Wrong pepper: nothing can decrypt the legacy store, so every device
    // on the account is refused. A preflight script must see that.
    let (_tmp, root, _legacy) = store_copy();
    let wrong = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let out = inspect(&root, wrong, &[MXID, DEV_A]);
    let text = all_output(&out);
    assert!(text.contains("REFUSED"), "{text}");
    assert!(!out.status.success(), "a refusal exited 0:\n{text}");
    assert!(!text.contains(wrong), "the pepper reached the output");
}

#[test]
fn a_refused_device_alone_is_a_nonzero_exit() {
    // The legacy owner is fine; only the one named device is refused,
    // because its per-device directory holds someone else's store.
    let (_tmp, root, legacy) = store_copy();
    std::fs::write(legacy.join(SUBJECT_FILE), "01JDEVASUBJECT\n").unwrap();
    let out = inspect(&root, PEPPER, &[MXID, "OTHERDEVICE"]);
    let text = stdout(&out);
    let dir = text
        .lines()
        .find_map(|l| l.strip_prefix("OTHERDEVICE: fresh "))
        .and_then(|rest| rest.split_whitespace().next())
        .map(PathBuf::from)
        .expect("no fresh line for OTHERDEVICE");
    let dev_b_dir = root
        .parent()
        .unwrap()
        .join(manifest()["device_store"]["dir"].as_str().unwrap());
    copy_tree(&dev_b_dir, &dir);

    let out = inspect(&root, PEPPER, &[MXID, DEV_A, "OTHERDEVICE"]);
    let text = all_output(&out);
    assert!(text.contains("OTHERDEVICE: REFUSED"), "{text}");
    assert!(!out.status.success(), "a refused device exited 0:\n{text}");
}

#[test]
fn a_legacy_store_nobody_can_claim_is_a_nonzero_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let legacy = tmp
        .path()
        .join(manifest()["legacy"]["dir"].as_str().unwrap());
    std::fs::create_dir_all(&legacy).unwrap();
    let out = inspect(&root, PEPPER, &[MXID]);
    let text = all_output(&out);
    assert!(text.contains("legacy owner: REFUSED"), "{text}");
    assert!(!out.status.success(), "{text}");
}

#[test]
fn a_missing_argument_or_environment_is_a_nonzero_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let out = inspect(tmp.path(), PEPPER, &[]);
    assert!(!out.status.success());
    let out = Command::new(env!("CARGO_BIN_EXE_matrix-mcp"))
        .args(["inspect-store", MXID])
        .env_clear()
        .output()
        .unwrap();
    assert!(!out.status.success());
}

/// Two processes opening one 0.17 store both run the 0.19 schema migration
/// unless something outside either process serialises them; the loser fails
/// with `duplicate column name: info`. An in-process lock cannot see the
/// other process. Here six processes start at once on one copy.
#[test]
fn concurrent_processes_opening_a_0_17_store_all_succeed() {
    for round in 0..3 {
        let (_tmp, root, _legacy) = store_copy();
        let children: Vec<_> = (0..6)
            .map(|_| {
                inspect_command(&root, PEPPER, &[MXID])
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for child in children {
            let out = child.wait_with_output().unwrap();
            let text = all_output(&out);
            assert!(
                out.status.success() && text.contains("legacy owner: HERMESHONOKA-MCP01"),
                "round {round}: a concurrent open failed:\n{text}"
            );
        }
    }
}
