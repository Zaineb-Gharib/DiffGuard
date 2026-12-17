# DiffGuard


Edit-aware security verification for LLM-assisted Python code modifications.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-0B1325)](https://www.python.org/) [![License: MIT](https://img.shields.io/badge/core-MIT-A9CDBE)](LICENSE) [![Research artifact](https://img.shields.io/badge/research-DGBench--Edit-F2B53A)](#evaluation)

DiffGuard is a research prototype that identifies security findings introduced by a candidate code edit, rather than reporting every pre-existing warning in the file. It combines an AST-based analyzer, semantic-delta attribution, functional verification and a bounded repair loop.

## Key capabilities

- Edit-aware attribution that suppresses matching legacy findings.
- Lightweight AST analysis with alias resolution, bounded def-use resolution and selected sanitizer recognition.
- Configurable verification gate with optional functional tests.
- Bounded, rule-guided repair with mandatory re-verification.
- Reproducible evaluation using DGBench-Edit.

## Architecture

```mermaid
flowchart LR
  B[Trusted base B] --> X[AST analysis]
  A[Candidate edit A] --> X
  X --> D[Semantic delta]
  A --> T[Optional functional tests]
  D --> G{Verification gate}
  T --> G
  G -->|ACCEPT or WARN| O[Report verdict]
  G -->|REJECT| R[Repair proposal]
  R -->|Re-verify candidate| X
```

The analyzer resolves import aliases, bounded intra-procedural def-use chains, and selected sanitizers. Findings are matched by location-independent fingerprints; the multiset difference attributes newly reported findings to an edit. Repairs are re-checked by the same gate, with a bounded iteration budget. Differential analysis itself is established; the contribution is the particular integration, benchmark, and empirical evaluation. See [technical architecture](docs/Architecture.md) for the implementation details and verdict semantics.

## Evaluation

DGBench-Edit contains 48 manually constructed candidate edits across 18 scenarios and 14 benchmark CWE classes. Of these, 26 are vulnerable; 19 are secure functional edits, and three are functionally broken. Exploit-style oracles cover 15 scenarios (39 cases).

| Configuration | Precision | Recall | False-alarm rate |
|---|---:|---:|---:|
| Pattern, whole file | 78.3% | 69.2% | 22.7% |
| AST, whole file | 83.9% | 100% | 22.7% |
| AST, changed lines | 100% | 84.6% | 0% |
| **DiffGuard** | **96.3%** | **100%** | **4.5%** |

![Detection performance](figures/fig_detection.png)

- Merge-gate accuracy: **47/48 (97.9%)**; zero vulnerable benchmark edits accepted, compared with 26/26 under tests alone.
- Robustness: **32/34 (94.1%)** transformed vulnerable edits detected; transformations were generated programmatically, not by live LLMs.
- Repair: **19/26 (73.1%)** passed the gate after one iteration. Of the 15 gate-accepted repairs with an oracle, 14 passed and one failed; four lacked an oracle.
- Mean cost: **0.56 ms** for static verification and **41.9 ms** for the full gate on the reported experimental machine.

![Merge-gate comparison](figures/fig_gate.png)

![Robustness and ablation](figures/fig_robustness.png)

These are results of a small, author-constructed benchmark, not guarantees of security in production code. See the [evaluation guide](docs/Reproducibility.md) and [raw results](results/).

## Getting started

Python 3.10 or newer is required. Clone the repository and run the following from its root. The core uses only the standard library:

```bash
python -m diffguard --help
python -m diffguard scan module.py
python -m diffguard check before.py after.py
```

The example paths refer to your own files. To run the benchmark and tests, install the research dependencies in a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q tests
```

Run the verifier on your own trusted local test files:

```bash
python -m diffguard check before.py after.py --tests test_target.py
python -m diffguard repair before.py after.py --tests test_target.py -o fixed.py
python -m diffguard git src/module.py
```

Reproduce the reported experiments from the repository root:

```bash
python benchmark/validate.py
python experiments/run_all.py
```

The original CSV/JSON results, repair patches, and figures are included; timing varies by machine. The experiment runner regenerates these artifacts. See [reproducibility instructions](docs/Reproducibility.md). Optional Bandit, Semgrep and live-LLM evaluation scripts are provided but were not part of the reported offline evaluation.

## Repository layout

| Directory | Contents |
|---|---|
| `diffguard/` | Analyzer, attribution, verification gate, repair, CLI |
| `benchmark/` | DGBench-Edit scenarios, security oracles, transformations |
| `experiments/` | Reproduction and optional external evaluation scripts |
| `tests/` | Unit tests |
| `results/` | Recorded CSV/JSON results, patches and audit |
| `figures/` | Experimental plots |
| `docs/` | Architecture and reproducibility guides |
| `.github/workflows/` | Automated unit testing |

## Limitations and responsible use

This is a research prototype, not a production security boundary. The analyzer is intra-procedural, has incomplete sanitizer and allow-list modeling, and may miss vulnerabilities or raise false positives. The subprocess test runner is **not a security sandbox**: candidate code can access the host environment and files. Execute only trusted code or use a properly isolated environment with no secrets or network access. Benchmark examples are synthetic and intended for controlled defensive testing. The benchmark and analyzer share an author; independent benchmarks and industrial baselines are important future work.

## Citation and license

Author: **Zineb Gharib**. See [CITATION.cff](CITATION.cff) for citation metadata and [LICENSE](LICENSE) for the MIT license.
