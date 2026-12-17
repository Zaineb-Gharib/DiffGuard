"""Diff extraction and the three finding-attribution strategies compared in the paper.

* ``file``  -- report every finding of the modified file (what running a SAST
               tool on the new version does).
* ``line``  -- report findings located on lines added/changed by the edit
               (the common "scan only the diff" practice of CI bots).
* ``delta`` -- DiffGuard's *semantic delta*: report findings whose
               location-independent fingerprint is present after the edit but
               not before (multiset difference).  This keeps legacy findings
               out of the report, survives line shifts, and still catches
               vulnerabilities that surface on an UNCHANGED line because the
               edit changed the data reaching it.
"""
from __future__ import annotations

import difflib
from dataclasses import dataclass
from typing import Iterable, List, Set

from .findings import Finding, multiset_difference

MODES = ("file", "line", "delta")


@dataclass
class EditDiff:
    unified: str
    changed_lines: Set[int]   # 1-based line numbers in the AFTER version
    added: int
    removed: int


def compute_diff(before: str, after: str, name: str = "target.py") -> EditDiff:
    a = before.splitlines()
    b = after.splitlines()
    changed: Set[int] = set()
    added = removed = 0
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("replace", "insert"):
            changed.update(range(j1 + 1, j2 + 1))
            added += j2 - j1
        if tag in ("replace", "delete"):
            removed += i2 - i1
    unified = "".join(difflib.unified_diff(
        [l + "\n" for l in a], [l + "\n" for l in b], fromfile=f"a/{name}", tofile=f"b/{name}"))
    return EditDiff(unified, changed, added, removed)


def _statement_span(f: Finding) -> Set[int]:
    n = max(1, f.snippet.count("\n") + 1)
    return set(range(f.line, f.line + n))


def attribute(mode: str, before: Iterable[Finding], after: Iterable[Finding], diff: EditDiff) -> List[Finding]:
    after = list(after)
    if mode == "file":
        return after
    if mode == "line":
        return [f for f in after if _statement_span(f) & diff.changed_lines]
    if mode == "delta":
        return multiset_difference(after, list(before))
    raise ValueError(f"unknown mode {mode!r}")


def fixed_findings(before: Iterable[Finding], after: Iterable[Finding]) -> List[Finding]:
    """Findings that the edit removed (reported for information)."""
    return multiset_difference(list(before), list(after))
