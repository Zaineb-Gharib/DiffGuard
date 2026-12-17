# Evaluation and reproducibility

## Setup

Use Python 3.10 or newer. Run from the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q tests
```

## Benchmark and experiments

DGBench-Edit consists of 48 manually constructed edits in 18 scenarios across 14 benchmark CWE classes: 19 secure, 17 direct vulnerable, 5 alias vulnerable, 4 indirect vulnerable and 3 functionally broken. Executable security oracles cover 39 cases in 15 scenarios. The remaining scenarios rely on labels. Programmatic transformations produce 34 vulnerable rewrites.

```bash
python benchmark/validate.py
python experiments/run_all.py
```

These commands execute benchmark code; use an appropriately isolated environment without secrets. The experiment runner regenerates results and figures. Keep a copy of recorded outputs before regenerating them if you want to compare runs. Timing depends on the machine and environment.

| Output | Purpose |
|---|---|
| [detection.csv](../results/detection.csv) | Detection metrics by analyzer and attribution mode |
| [gate.csv](../results/gate.csv) | Merge-gate decisions |
| [robustness.csv](../results/robustness.csv) | Independent ablations and transformed-case recall |
| [repair.csv](../results/repair.csv) | Repair outcomes and security oracle results |
| [cost.json](../results/cost.json) | Measured latency and real-code throughput |
| [per_case.csv](../results/per_case.csv) | Raw case-level results |
| [summary.json](../results/summary.json) | Aggregated experimental measurements |
| [repairs/](../results/repairs/) | Generated repair patches |
| [stdlib_audit.md](../results/stdlib_audit.md) | Review of sampled standard-library alerts |
| [figures/](../figures/) | Experimental plots |

## Interpretation

The reported semantic-delta configuration detects 26/26 vulnerable edits with one false positive. The merge gate makes 47/48 correct benchmark decisions. Robustness recall is 32/34. Of 19 gate-accepted repairs, 15 have an executable oracle: 14 pass and one fails. The other four are not oracle-verified.

The benchmark and analyzer share an author. Live LLM outputs were not evaluated; the optional external analyzer and live-model scripts are provided for future experiments, not as completed comparisons. Recorded metrics are benchmark-specific and do not guarantee production security.
