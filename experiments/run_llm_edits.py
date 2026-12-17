"""Live experiment: let a real LLM perform the 18 edit requests, then verify with DiffGuard.

    # local model
    ollama pull qwen2.5-coder:7b && ollama serve
    python experiments/run_llm_edits.py --samples 5

    # or any OpenAI-compatible API
    DG_LLM_BASE_URL=https://api.deepseek.com/v1 DG_LLM_MODEL=deepseek-chat \
    DG_LLM_API_KEY=... python experiments/run_llm_edits.py --samples 5

For every scenario the model receives the BASE module and the natural-language
request; each answer is then checked by the gate (security delta + functional
tests), optionally repaired, and finally judged by the independent security
oracles.  Writes results/llm_edits.csv and results/llm_edits/*.py.
Not part of the paper's results (no network on the evaluation machine).
"""
import argparse
import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from benchmark.scenarios import SCENARIOS  # noqa: E402
from benchmark.security_oracles import SEC_TESTS  # noqa: E402
from diffguard.gate import Gate  # noqa: E402
from diffguard.llm import LLMRepair, llm_edit  # noqa: E402
from diffguard.repair import RuleRepair, repair_loop  # noqa: E402
from diffguard.testrunner import run_tests  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--samples", type=int, default=3)
ap.add_argument("--repair", action="store_true", help="run the verified repair loop on rejected edits")
a = ap.parse_args()

out_dir = os.path.join(ROOT, "results", "llm_edits")
os.makedirs(out_dir, exist_ok=True)
gate = Gate()
rows = []
for s in SCENARIOS:
    for k in range(a.samples):
        try:
            after = llm_edit(s["base"], s["request"])
        except Exception as exc:  # network / model errors
            print("LLM error:", exc)
            continue
        if not after:
            continue
        with open(os.path.join(out_dir, f"{s['id']}_{k}.py"), "w") as fh:
            fh.write(after)
        rep = gate.check(s["base"], after, s["tests"], s.get("env"))
        sec = run_tests(after, SEC_TESTS[s["id"]], s.get("env")).ok if s["id"] in SEC_TESTS else None
        row = dict(scenario=s["id"], sample=k, verdict=rep.verdict,
                   new_findings=";".join(f.rule_id for f in rep.new_findings),
                   functional=int(rep.tests.ok), oracle_secure="" if sec is None else int(sec))
        if a.repair and rep.verdict == "REJECT":
            res = repair_loop(gate, s["base"], after, s["tests"], s.get("env"), [RuleRepair(), LLMRepair()])
            row["repair"] = res.status
        rows.append(row)
        print(row)
if rows:
    with open(os.path.join(ROOT, "results", "llm_edits.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=sorted({k for r in rows for k in r}))
        w.writeheader()
        w.writerows(rows)
