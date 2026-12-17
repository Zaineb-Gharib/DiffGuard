"""Command-line interface.

Examples::

    # verify an edit (before/after files), optional tests
    python -m diffguard check before.py after.py --tests test_target.py

    # verify and try to repair automatically, writing the fixed file
    python -m diffguard repair before.py after.py --tests test_target.py -o fixed.py

    # verify the working-tree change of a file against git HEAD
    python -m diffguard git path/to/file.py

    # scan a single file (no diff)
    python -m diffguard scan file.py
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys

from .analyzers.ast_rules import AstAnalyzer
from .analyzers.external import BanditAnalyzer, SemgrepAnalyzer
from .analyzers.regex_rules import RegexAnalyzer
from .gate import Gate, REJECT
from .repair import RuleRepair, repair_loop


def _read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def _analyzers(names):
    table = {"ast": AstAnalyzer, "regex": RegexAnalyzer, "bandit": BanditAnalyzer, "semgrep": SemgrepAnalyzer}
    out = []
    for n in names.split(","):
        cls = table[n.strip()]
        if hasattr(cls, "available") and not cls.available():
            print(f"[diffguard] {n} not installed - skipped", file=sys.stderr)
            continue
        out.append(cls())
    return out


def _print(report, as_json):
    if as_json:
        print(json.dumps(report.summary(), indent=2))
        return
    print(f"verdict: {report.verdict}")
    for r in report.reasons:
        print(f"  reason: {r}")
    for f in report.new_findings:
        print(f"  NEW  {f.severity:<6} {f.cwe:<9} line {f.line:<4} {f.rule_id}: {f.message}")
    for f in report.fixed:
        print(f"  FIXED {f.cwe} {f.rule_id} ({f.snippet.strip()[:60]})")
    print(f"  time: {report.timings_ms['total']:.1f} ms")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="diffguard", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--analyzers", default="ast", help="comma list of ast,regex,bandit,semgrep")
    ap.add_argument("--mode", default="delta", choices=["file", "line", "delta"])
    ap.add_argument("--threshold", default="MEDIUM", choices=["LOW", "MEDIUM", "HIGH"])
    ap.add_argument("--json", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check"); c.add_argument("before"); c.add_argument("after"); c.add_argument("--tests")
    r = sub.add_parser("repair"); r.add_argument("before"); r.add_argument("after"); r.add_argument("--tests")
    r.add_argument("-o", "--output"); r.add_argument("--llm", action="store_true",
                                                    help="also use an LLM repair strategy (see llm.py)")
    r.add_argument("--max-iter", type=int, default=3)
    g = sub.add_parser("git"); g.add_argument("path"); g.add_argument("--rev", default="HEAD")
    g.add_argument("--tests")
    s = sub.add_parser("scan"); s.add_argument("path")
    a = ap.parse_args(argv)

    gate = Gate(_analyzers(a.analyzers), mode=a.mode, threshold=a.threshold)
    tests = _read(a.tests) if getattr(a, "tests", None) else None
    if a.cmd == "scan":
        for f in gate.scan(_read(a.path)):
            print(f"{f.severity:<6} {f.cwe:<9} line {f.line:<4} {f.rule_id}: {f.message}")
        return 0
    if a.cmd == "git":
        before = subprocess.run(["git", "show", f"{a.rev}:{a.path}"], capture_output=True, text=True).stdout
        report = gate.check(before, _read(a.path), tests)
        _print(report, a.json)
        return 1 if report.verdict == REJECT else 0
    before, after = _read(a.before), _read(a.after)
    if a.cmd == "check":
        report = gate.check(before, after, tests)
        _print(report, a.json)
        return 1 if report.verdict == REJECT else 0
    strategies = [RuleRepair()]
    if a.llm:
        from .llm import LLMRepair
        strategies.append(LLMRepair())
    res = repair_loop(gate, before, after, tests, strategies=strategies, max_iter=a.max_iter)
    print(f"repair status: {res.status} after {res.iterations} iteration(s) {res.reason}")
    _print(res.final, a.json)
    if a.output and res.status == "REPAIRED":
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(res.final_source)
        print(f"fixed file written to {a.output}")
    return 0 if res.status in ("REPAIRED", "NOT_NEEDED") else 1


if __name__ == "__main__":
    sys.exit(main())
