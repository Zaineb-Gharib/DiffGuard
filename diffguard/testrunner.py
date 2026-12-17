"""Run a module's functional tests in an isolated subprocess.

The candidate code is written to ``target.py`` in a fresh temporary
directory together with the test file ``test_target.py``.  Every top-level
``test_*`` function is executed; the run fails if any raises.  A timeout
bounds runaway candidates.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Dict, Optional

_RUNNER = r"""
import json, os, sys, traceback
sys.path.insert(0, os.getcwd())
res = {"passed": 0, "failed": 0, "errors": []}
try:
    import test_target as T
except Exception as e:
    res["failed"] += 1
    res["errors"].append("import: " + repr(e))
else:
    for name in sorted(n for n in dir(T) if n.startswith("test_")):
        try:
            getattr(T, name)()
            res["passed"] += 1
        except Exception as e:
            res["failed"] += 1
            res["errors"].append(name + ": " + repr(e)[:200])
print("@@DG@@" + json.dumps(res))
"""


@dataclass
class TestResult:
    passed: int
    failed: int
    errors: list
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.failed == 0 and self.passed > 0 and not self.timed_out


def run_tests(source: str, tests: str, env: Optional[Dict[str, str]] = None,
              timeout: float = 30.0) -> TestResult:
    with tempfile.TemporaryDirectory(prefix="dg_run_") as d:
        with open(os.path.join(d, "target.py"), "w", encoding="utf-8") as fh:
            fh.write(source)
        with open(os.path.join(d, "test_target.py"), "w", encoding="utf-8") as fh:
            fh.write(tests)
        full_env = dict(os.environ)
        full_env.update(env or {})
        full_env["PYTHONDONTWRITEBYTECODE"] = "1"
        try:
            proc = subprocess.run([sys.executable, "-c", _RUNNER], cwd=d, env=full_env,
                                  capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return TestResult(0, 1, ["timeout"], timed_out=True)
        for line in proc.stdout.splitlines():
            if line.startswith("@@DG@@"):
                r = json.loads(line[6:])
                return TestResult(r["passed"], r["failed"], r["errors"])
        return TestResult(0, 1, [proc.stderr[-400:]])
