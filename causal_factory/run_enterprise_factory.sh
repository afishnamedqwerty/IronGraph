#!/usr/bin/env bash
# End-to-End Enterprise Dataset Factory & Tinker Fine-Tuning Pipeline (Part II)
# Supply your org's Tier-1 closed IR JSONL -> fit structural profile -> generate Tiers 2–5 ->
# run QA Gates G1–G9 -> fine-tune Inkling-2-Mini-SecGraph with Tinker -> verify Gate 0 parity!
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIER1_INPUT="${1:-${ROOT_DIR}/causal_factory/examples/sample_enterprise_tier1_incidents.jsonl}"
OUT_BASE="${2:-${ROOT_DIR}/causal_factory/out/enterprise_run}"
TINKER_MODE="${TINKER_MODE---dry-run}"

WORK_DIR="${OUT_BASE}/tiers"
PACKAGED_DIR="${OUT_BASE}/packaged"
TINKER_DIR="${OUT_BASE}/tinker_model"

echo "=== [1/7] Onboarding Enterprise Tier-1 Data & Fitting Structural Profile ==="
python3 "${ROOT_DIR}/causal_factory/scripts/00_onboard_enterprise_tier1.py" \
  --input-incidents "${TIER1_INPUT}" \
  --out-dir "${WORK_DIR}"

echo "=== [2/7] Generating Tier-2 Purple Team Golden Calibration Corpus ==="
python3 "${ROOT_DIR}/causal_factory/scripts/02_generate_tier2_purple_team.py" \
  --profile "${WORK_DIR}/enterprise_structural_profile.json" \
  --campaigns-per-type 2 \
  --out-file "${WORK_DIR}/tier2_purple_team.jsonl"

echo "=== [3/7] Generating Tier-3 8-Arm Interventional Counterfactual Families ==="
python3 "${ROOT_DIR}/causal_factory/scripts/03_generate_tier3_counterfactuals.py" \
  --profile "${WORK_DIR}/enterprise_structural_profile.json" \
  --num-families 20 \
  --out-file "${WORK_DIR}/tier3_counterfactuals.jsonl"

echo "=== [4/7] Generating Tier-4 Adversarial Content & Quarantined Summarizer Corpus ==="
python3 "${ROOT_DIR}/causal_factory/scripts/04_generate_tier4_adversarial_content.py" \
  --num-samples 48 \
  --out-file "${WORK_DIR}/tier4_adversarial_content.jsonl"

echo "=== [5/7] Generating Tier-5 16-Fault Ingestion Integrity Corpus ==="
python3 "${ROOT_DIR}/causal_factory/scripts/05_generate_tier5_ingestion_faults.py" \
  --profile "${WORK_DIR}/enterprise_structural_profile.json" \
  --samples-per-fault 2 \
  --out-file "${WORK_DIR}/tier5_ingestion_faults.jsonl"

echo "=== [6/7] Running Quality Gates G1–G9 & Packaging Tinker Datasets ==="
python3 "${ROOT_DIR}/causal_factory/scripts/06_run_qa_gates_and_package.py" \
  --work-dir "${WORK_DIR}" \
  --out-dir "${PACKAGED_DIR}"

echo "=== [7/7] Fine-Tuning Inkling-2-Mini-SecGraph with Tinker (${TINKER_MODE:-live}) ==="
if [[ -n "${TINKER_MODE}" ]]; then
  python3 "${ROOT_DIR}/causal_factory/scripts/07_finetune_tinker.py" \
    --dataset-dir "${PACKAGED_DIR}" \
    --out-dir "${TINKER_DIR}" \
    ${TINKER_MODE}
else
  python3 "${ROOT_DIR}/causal_factory/scripts/07_finetune_tinker.py" \
    --dataset-dir "${PACKAGED_DIR}" \
    --out-dir "${TINKER_DIR}"
fi

echo "=== DONE! Artifacts written to ${OUT_BASE} ==="
echo "Verify Gate 0 compatibility before deploying to self-hosted SGLang:"
echo "  cargo run --bin irongraph-server -- gate0-check --training-manifest ${TINKER_DIR}/training_manifest.yaml --production-manifest contracts/manifest.yaml"
