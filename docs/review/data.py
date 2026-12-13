"""Check the committed demo release and, optionally, a separate factory dry run."""
from collections import Counter
import json
from pathlib import Path
import sys


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def payload(record):
    if "model_input" in record:
        return record["model_input"]["enrichment_payload"]
    if "enrichment_payload" in record:
        return record["enrichment_payload"]
    return json.loads(record["messages"][1]["content"].split("\n", 1)[1])


def fingerprint(record):
    return json.dumps(payload(record), sort_keys=True)


demo = Path("causal_data/release_v2.1")
train = rows(demo / "sft_verdict_train.jsonl")
tasks = rows(demo / "rlvr_triage_tasks.jsonl")
evaluation = rows(demo / "eval_suites/counterfactual_sensitivity.jsonl")
audit = rows(demo / "eval_suites/ingestion_audit.jsonl")
train_inputs = set(map(fingerprint, train))
print("SFT train inputs shared with RLVR", len(train_inputs & set(map(fingerprint, tasks))))
print("SFT train inputs shared with counterfactual suite", len(train_inputs & set(map(fingerprint, evaluation))))
print("Counterfactual split labels", Counter(r["split"] for r in evaluation))
families = {r["family_id"] for r in tasks}
overlap = [r for r in evaluation if r["family_id"] in families]
print("Counterfactual families also in RLVR", len({r["family_id"] for r in overlap}),
      "overlapping rows by split", Counter(r["split"] for r in overlap))
for name, data in [("counterfactual", evaluation), ("audit", audit)]:
    print(name, "labels", Counter((r["hidden_labels"]["triage_class"],
                                  r["hidden_labels"]["severity"]) for r in data))

if len(sys.argv) == 2:
    run = Path(sys.argv[1])
    tier3 = rows(run / "tiers/tier3_counterfactuals.jsonl")
    tier5 = rows(run / "tiers/tier5_ingestion_faults.jsonl")
    print("Dry run Tier 3", Counter(r["arm"] for r in tier3))
    failed = [r for r in tier5 if not r["verifier_results"]["all_passed"]]
    print("Dry run Tier 5 verifier failures", Counter(r["split"] for r in failed))
    for split in ("train", "val", "test"):
        packaged = rows(run / f"packaged/sft_{split}.jsonl")
        included = {r["sample_id"] for r in packaged}
        print(split, "failed Tier 5 rows packaged", sum(r["sample_id"] in included for r in failed),
              "of", len(packaged))
