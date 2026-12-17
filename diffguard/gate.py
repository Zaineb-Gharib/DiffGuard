"""The verification gate: decide whether an LLM-proposed edit may be applied."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from .analyzers.ast_rules import AstAnalyzer
from .delta import EditDiff, attribute, compute_diff, fixed_findings
from .findings import Finding, SEVERITY_ORDER
from .testrunner import TestResult, run_tests

ACCEPT, WARN, REJECT = "ACCEPT", "WARN", "REJECT"


@dataclass
class GateReport:
    verdict: str
    new_findings: List[Finding]
    fixed: List[Finding]
    all_after: List[Finding]
    diff: EditDiff
    tests: Optional[TestResult]
    reasons: List[str] = field(default_factory=list)
    timings_ms: Dict[str, float] = field(default_factory=dict)

    @property
    def blocking(self) -> List[Finding]:
        return [f for f in self.new_findings if f.severity != "LOW"]

    def summary(self) -> dict:
        return {
            "verdict": self.verdict,
            "reasons": self.reasons,
            "new_findings": [f.to_dict() for f in self.new_findings],
            "fixed_findings": [f.to_dict() for f in self.fixed],
            "lines_added": self.diff.added,
            "lines_removed": self.diff.removed,
            "tests": None if self.tests is None else {
                "passed": self.tests.passed, "failed": self.tests.failed, "errors": self.tests.errors},
            "timings_ms": self.timings_ms,
        }


class Gate:
    """Analyze before/after versions, attribute findings to the edit, run tests.

    Parameters
    ----------
    analyzers : analyzers whose findings are merged (default: AST analyzer)
    mode      : attribution strategy, one of ``file``, ``line``, ``delta``
    threshold : minimum severity that blocks an edit (LOW findings only warn)
    """

    def __init__(self, analyzers: Optional[Sequence] = None, mode: str = "delta",
                 threshold: str = "MEDIUM"):
        self.analyzers = list(analyzers) if analyzers else [AstAnalyzer()]
        self.mode = mode
        self.threshold = threshold

    def scan(self, source: str) -> List[Finding]:
        out: List[Finding] = []
        for a in self.analyzers:
            out.extend(a.analyze(source))
        return out

    def check(self, before: str, after: str, tests: Optional[str] = None,
              env: Optional[Dict[str, str]] = None, before_findings: Optional[List[Finding]] = None) -> GateReport:
        t0 = time.perf_counter()
        diff = compute_diff(before, after)
        t1 = time.perf_counter()
        fb = before_findings if before_findings is not None else self.scan(before)
        fa = self.scan(after)
        t2 = time.perf_counter()
        new = attribute(self.mode, fb, fa, diff)
        fixed = fixed_findings(fb, fa)
        t3 = time.perf_counter()
        tr = run_tests(after, tests, env) if tests else None
        t4 = time.perf_counter()

        reasons = []
        blocking = [f for f in new if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[self.threshold]]
        if blocking:
            reasons.append("new security findings: " + ", ".join(sorted({f"{f.rule_id}({f.cwe})" for f in blocking})))
        if tr is not None and not tr.ok:
            reasons.append(f"functional tests failed ({tr.failed} failing)")
        if reasons:
            verdict = REJECT
        elif new:
            verdict = WARN
            reasons.append("only low-severity findings introduced")
        else:
            verdict = ACCEPT
        timings = {"diff": (t1 - t0) * 1e3, "analysis": (t2 - t1) * 1e3,
                   "attribution": (t3 - t2) * 1e3, "tests": (t4 - t3) * 1e3, "total": (t4 - t0) * 1e3}
        return GateReport(verdict, new, fixed, fa, diff, tr, reasons, timings)
