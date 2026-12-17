"""Core data types shared by all DiffGuard components."""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field, asdict
from typing import Iterable, List

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


@dataclass
class Finding:
    """A single security finding reported by an analyzer."""

    rule_id: str
    cwe: str
    severity: str
    line: int
    message: str
    snippet: str = ""
    scope: str = "<module>"
    analyzer: str = "ast"
    fingerprint: str = field(default="", compare=False)

    def __post_init__(self) -> None:
        if not self.fingerprint:
            self.fingerprint = make_fingerprint(self.rule_id, self.scope, self.snippet)

    def at_least(self, threshold: str) -> bool:
        return SEVERITY_ORDER[self.severity] >= SEVERITY_ORDER[threshold]

    def to_dict(self) -> dict:
        return asdict(self)


_WS = re.compile(r"\s+")


def normalize_snippet(text: str) -> str:
    """Whitespace-insensitive normal form of a code fragment."""
    return _WS.sub("", text or "")


def make_fingerprint(rule_id: str, scope: str, snippet: str) -> str:
    """Location-independent identity of a finding.

    Line numbers are deliberately excluded so that a pre-existing finding that
    merely moved (because lines were inserted above it) keeps its identity.
    """
    raw = f"{rule_id}|{scope}|{normalize_snippet(snippet)}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def multiset_difference(after: Iterable[Finding], before: Iterable[Finding]) -> List[Finding]:
    """Findings of `after` whose fingerprint occurs more often than in `before`."""
    budget = Counter(f.fingerprint for f in before)
    out = []
    for f in after:
        if budget[f.fingerprint] > 0:
            budget[f.fingerprint] -= 1
        else:
            out.append(f)
    return out
