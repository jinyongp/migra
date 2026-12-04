//! Native test fixture for the registered external adapter conversation.
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

fn request(input: &mut impl BufRead) -> Value {
    let mut line = String::new();
    input.read_line(&mut line).expect("read fixture request");
    serde_json::from_str(&line).expect("decode fixture request")
}

fn reply(request: &Value, result: Value) {
    let mut output = io::stdout().lock();
    serde_json::to_writer(
        &mut output,
        &json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
    )
    .expect("encode fixture response");
    writeln!(output).expect("terminate fixture response");
    output.flush().expect("send fixture response");
}

fn main() {
    let mut input = io::stdin().lock();
    let initialize = request(&mut input);
    assert_eq!(initialize["method"], "migra.initialize");
    let params = &initialize["params"];
    reply(
        &initialize,
        json!({
            "protocol_major": params["protocol_major"],
            "protocol_minor": params["protocol_minor"],
            "descriptor": params["descriptor"],
            "profile": params["profile"],
            "supported_operations": [],
            "evidence": [],
        }),
    );
    let call = request(&mut input);
    assert_eq!(input.read(&mut [0u8; 1]).unwrap(), 0, "extra fixture input");
    let args = &call["params"];
    match call["method"].as_str() {
        Some("migra.inspect") => {
            assert_eq!(params["role"], "inspect");
            assert_eq!(args["endpoint"]["path"], "fixture.db");
            assert_eq!(args["selector"]["type"], "fixture.scope");
            let stamp = json!({"observed_at": "2026-12-04T00:00:00Z", "evidence": []});
            let check = json!({"kind": "satisfied", "stamp": stamp});
            reply(
                &call,
                json!({"inspection": {
                    "target": args["target"], "stamp": stamp,
                    "identity": check, "profile_eligibility": check, "scope": check, "facts": [],
                    "coverage": {"requested": args["requested_facts"], "checked": [], "excluded": [], "unsupported": []},
                    "actual_identity": {"kind": "observed", "stamp": stamp, "value": {
                        "kind": "database", "physical_target_id": "external-fixture-db", "authority_presence": "absent",
                    }},
                }}),
            );
        }
        Some("migra.compile") => {
            assert_eq!(params["role"], "writer");
            reply(
                &call,
                json!({"result": {"kind": "complete", "result": {
                    "compile_attempt": args["compile_attempt"],
                    "output": {
                        "recipe": args["input"]["input_ir"], "assets": [], "source_map": [], "generated_blobs": [],
                        "determinism": {"kind": "deterministic", "inputs": []},
                    },
                    "output_receipt": args["staging_manifest"],
                    "attempt_revision": "fixture-complete",
                    "observations": [],
                }}}),
            );
        }
        _ => panic!("unexpected fixture method"),
    }
}
