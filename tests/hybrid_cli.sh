#!/usr/bin/env bash
# Exercise only the signed synthetic tenant in an isolated journal.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=target/debug/irongraph-server
fixtures=tests/fixtures/hybrid
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
hybrid=("$bin" hybrid --db "$work/pilot.sqlite" --trust "$fixtures/trust.json")
"$bin" verify-hybrid
"$bin" prepare-evidence --trust "$fixtures/trust.json" "$fixtures/metadata.json" >"$work/prepared"
"${hybrid[@]}" import "$fixtures/pages.json" --replay
"${hybrid[@]}" explain --at 1700000002 --revision 3 --entry P --context task1 >"$work/report"
"${hybrid[@]}" compare 3 4 --baseline-at 1700000002 --at 1700000003 --entry P --context task1 >"$work/readback"
"${hybrid[@]}" tool lineage.get_secret_blast_radius K1 --at 1700000002 --revision 3 --context task1 >"$work/tool"
"${hybrid[@]}" tool lineage.get_collector_coverage K1 --at 1700000002 --revision 3 --context task1 >"$work/coverage"
"${hybrid[@]}" shadow RevokePubliclyExposedCredential K1 "$fixtures/shadow.json" --at 1700000002 --revision 3 --context task1 >"$work/decision"
"${hybrid[@]}" explain --at 1700000004 --revision 5 --context task1 >"$work/residual"
"${hybrid[@]}" outbox >"$work/cases"
python3 - "$work" <<'PY'
import json, sys
from pathlib import Path
def read(name):
    return json.loads((Path(sys.argv[1]) / name).read_text())
assert len(read("prepared")["page"]["changes"]) == 6
assert read("report")["proposals"][0]["marginal_tre_bp"] == 4000
assert read("report")["proposals"][0]["marginal_tre_a_bp"] == 0
assert read("report")["graph"]["standing"]["static_bindings"] == [["K1","S"]]
assert read("report")["coverage"]["vaulted_bp"] is None
graph = read("residual")["graph"]
assert graph["exposure"]["lower_bp"] == 2000
assert graph["tre_a"]["origins"]["lower_bp"] == 10000
assert graph["standing"]["static_bindings"] == []
assert graph["standing"]["downstream"] == [["Tool","S"]]
assert graph["tre_a"]["routes"][0]["agent"] == "R"
assert read("readback")["readback"]["observed_disconnect"]
assert read("tool")["reaches_tier0"]
assert not read("decision")["would_allow"] and not read("decision")["dispatched"]
assert len([c for c in read("cases") if c["evidence"]["code"] == "D6A"]) == 1
case = next(c for c in read("cases") if c["evidence"]["code"] == "D6A")
assert case["support"][0]["cedar"]["would_allow"] is False
import os
if os.environ.get("IG_VERIFY_WORLDSIM") == "1":
    import yaml
    from causal_factory.worldsim.oracle_verifiers import evaluate_hybrid_citations
    kinds = yaml.safe_load(Path("contracts/tier1/esr_semantic.v3.yaml").read_text())["kinds"]
    coverage = read("coverage")
    def check(response, citation, detector="D6A"):
        return evaluate_hybrid_citations(
            {"decisive_evidence": [citation]}, detector=detector, subject="N01",
            revision=3, valid_at=1700000002, tool_results=[response], vendor_kinds=set(kinds)
        )
    alias = coverage["coverage_evidence"]
    assert all(check(coverage, alias).values())
    assert not check(coverage, "CONSUMED_BY")["V13"]
    assert not check(dict(coverage, complete=False), alias)["V14"]
    assert not check(dict(coverage, node="N02"), alias)["V14"]
    assert not check(dict(coverage, revision=4), alias)["V14"]
    result = read("tool")
    evidence = result["edges"][0]["evidence"]
    assert check(result, evidence)["V13"]
    assert not check(result, evidence)["V14"]
    result["edges"][0]["vendor_kind"] = "CONSUMED_BY"
    assert not check(result, evidence)["V13"]
    from causal_factory.worldsim.hybrid_lineage import generate_v3_counterfactual_family, generate_v3_tier5_faults
    fam = generate_v3_counterfactual_family("fam_v3_smoke", set(kinds))
    assert len(fam) == 4 and len(generate_v3_tier5_faults(set(kinds))) == 4
    print("Hybrid V13, V14 and v3 WORLDSIM counterfactual checks passed")
print("Hybrid CLI checks passed")
PY
