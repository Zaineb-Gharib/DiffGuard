"""Optional adapters for industrial SAST tools (Bandit, Semgrep).

They are used automatically when the executables are on PATH and silently
skipped otherwise, so DiffGuard keeps working on machines without network
access.  Install with ``pip install bandit semgrep``.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from typing import List

from ..findings import Finding

_BANDIT_SEV = {"LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH"}


def _write_tmp(source: str) -> str:
    fd, path = tempfile.mkstemp(suffix=".py", prefix="dg_")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(source)
    return path


def _line_text(source: str, line: int) -> str:
    lines = source.splitlines()
    return lines[line - 1].strip() if 0 < line <= len(lines) else ""


class BanditAnalyzer:
    name = "bandit"

    @staticmethod
    def available() -> bool:
        return shutil.which("bandit") is not None

    def analyze(self, source: str) -> List[Finding]:
        path = _write_tmp(source)
        try:
            proc = subprocess.run(["bandit", "-q", "-f", "json", path],
                                  capture_output=True, text=True, timeout=120)
            data = json.loads(proc.stdout or "{}")
        finally:
            os.unlink(path)
        out = []
        for r in data.get("results", []):
            cwe = r.get("issue_cwe", {}).get("id")
            line = int(r.get("line_number", 0))
            out.append(Finding(
                rule_id=f"BANDIT-{r.get('test_id')}", cwe=f"CWE-{cwe}" if cwe else "N/A",
                severity=_BANDIT_SEV.get(r.get("issue_severity", "LOW"), "LOW"), line=line,
                message=r.get("issue_text", ""), snippet=_line_text(source, line),
                scope="<file>", analyzer=self.name))
        return out


class SemgrepAnalyzer:
    name = "semgrep"

    def __init__(self, config: str = "p/python"):
        self.config = config

    @staticmethod
    def available() -> bool:
        return shutil.which("semgrep") is not None

    def analyze(self, source: str) -> List[Finding]:
        path = _write_tmp(source)
        try:
            proc = subprocess.run(["semgrep", "--quiet", "--json", "--config", self.config, path],
                                  capture_output=True, text=True, timeout=300)
            data = json.loads(proc.stdout or "{}")
        finally:
            os.unlink(path)
        out = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            cwe = meta.get("cwe", ["N/A"])
            cwe = (cwe[0] if isinstance(cwe, list) else cwe).split(":")[0]
            sev = {"ERROR": "HIGH", "WARNING": "MEDIUM"}.get(extra.get("severity", ""), "LOW")
            line = int(r.get("start", {}).get("line", 0))
            out.append(Finding(
                rule_id=f"SEMGREP-{r.get('check_id', '?').split('.')[-1]}", cwe=cwe, severity=sev,
                line=line, message=extra.get("message", ""), snippet=_line_text(source, line),
                scope="<file>", analyzer=self.name))
        return out
