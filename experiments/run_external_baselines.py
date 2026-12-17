"""Compare Bandit / Semgrep with DiffGuard on DGBench-Edit (needs network to install).

    pip install bandit semgrep
    python experiments/run_external_baselines.py

Writes results/external_baselines.csv.  Not part of the paper's results because
the evaluation machine had no network access; provided for replication.
"""
import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from benchmark.scenarios import iter_cases  # noqa: E402
from diffguard.analyzers.ast_rules import AstAnalyzer  # noqa: E402
from diffguard.analyzers.external import BanditAnalyzer, SemgrepAnalyzer  # noqa: E402
from experiments.run_all import detect, prf  # noqa: E402

analyzers = [("DiffGuard AST", AstAnalyzer())]
if BanditAnalyzer.available():
    analyzers.append(("Bandit", BanditAnalyzer()))
if SemgrepAnalyzer.available():
    analyzers.append(("Semgrep p/python", SemgrepAnalyzer()))
if len(analyzers) == 1:
    sys.exit("Neither bandit nor semgrep is installed: pip install bandit semgrep")

cases = list(iter_cases())
rows = []
for name, an in analyzers:
    for mode in ("file", "line", "delta"):
        tp = fp = fn = tn = 0
        for c in cases:
            pred = bool(detect(an, mode, c["before"], c["after"]))
            if c["vuln"]:
                tp += pred; fn += not pred
            else:
                fp += pred; tn += not pred
        p, r, f = prf(tp, fp, fn, tn)
        rows.append(dict(analyzer=name, mode=mode, TP=tp, FP=fp, FN=fn, TN=tn,
                         precision=round(p, 3), recall=round(r, 3), F1=round(f, 3)))
        print(rows[-1])
with open(os.path.join(ROOT, "results", "external_baselines.csv"), "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
