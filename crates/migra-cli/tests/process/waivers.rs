//! Waivers of a project that has none.
use super::checkouts::{Machine, done, refused};
use super::*;
use serde_json::json;

#[test]
fn waiver_commands_change_nothing_without_a_waiver() {
    let machine = Machine::new();
    let (home, folder) = (machine.folder("home"), machine.folder("project"));
    done(&folder, &home, &["init"]);
    let digest = format!("sha256:{}", "0".repeat(64));
    let issue = json!({
        "api_version": 1, "command": ["waiver", "issue"], "request_id": "issue",
        "body": {"waiver_request_id": "absent", "if_revision": digest, "policy_evidence": [
            {"kind": "migra.data", "format_revision": 1, "digest": digest, "byte_length": "1"},
        ]},
    });
    fs::write(folder.join("issue.json"), issue.to_string()).unwrap();
    let revoke = ["waiver", "revoke", "absent", "--if-revision", &digest];
    refused(&folder, &home, &["waiver", "show", "absent"], "waiver.id");
    refused(
        &folder,
        &home,
        &["waiver", "issue", "--input", "issue.json"],
        "waiver.id",
    );
    refused(
        &folder,
        &home,
        &[&revoke[..], &["--reason", "Not needed."]].concat(),
        "waiver.id",
    );
    let listed = done(&folder, &home, &["waiver", "list"]);
    assert_eq!(listed["data"]["items"], json!([]));
}
