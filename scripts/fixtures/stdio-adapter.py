"""Fixture program executed through the real registered stdio boundary."""

import json
import sys


def reply(request, result):
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


initialize = json.loads(sys.stdin.readline())
params = initialize["params"]
assert initialize["method"] == "migra.initialize"
result = {key: params[key] for key in ("protocol_major", "protocol_minor", "descriptor", "profile")}
reply(initialize, result | {"supported_operations": [], "evidence": []})
request = json.loads(sys.stdin.readline())
assert not sys.stdin.read(), "unexpected trailing input"
arguments = request["params"]
stamp = {"observed_at": "2026-12-04T00:00:00Z", "evidence": []}
if request["method"] == "migra.inspect":
    assert params["role"] == "inspect"
    assert arguments["endpoint"]["path"] == "fixture.db"
    assert arguments["selector"]["type"] == "fixture.scope"
    check = {"kind": "satisfied", "stamp": stamp}
    identity = {"kind": "database", "physical_target_id": "external-fixture-db", "authority_presence": "absent"}
    reply(request, {"inspection": {"target": arguments["target"], "stamp": stamp,
                                   "identity": check, "profile_eligibility": check, "scope": check, "facts": [],
                                   "coverage": {"requested": arguments["requested_facts"], "checked": [], "excluded": [], "unsupported": []},
                                   "actual_identity": {"kind": "observed", "stamp": stamp, "value": identity}}})
elif request["method"] == "migra.compile":
    assert params["role"] == "writer"
    output = {"recipe": arguments["input"]["input_ir"], "assets": [], "source_map": [], "generated_blobs": [],
              "determinism": {"kind": "deterministic", "inputs": []}}
    reply(request, {"result": {"kind": "complete", "result": {"compile_attempt": arguments["compile_attempt"],
                                                              "output": output, "output_receipt": arguments["staging_manifest"],
                                                              "attempt_revision": "fixture-complete", "observations": []}}})
else:
    raise AssertionError(request["method"])
