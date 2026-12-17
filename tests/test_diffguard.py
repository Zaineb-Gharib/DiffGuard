"""Unit tests for DiffGuard (run: python -m pytest -q)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from diffguard import ACCEPT, REJECT, AstAnalyzer, Gate, RegexAnalyzer, RuleRepair, repair_loop
from diffguard.delta import attribute, compute_diff

A = AstAnalyzer()


def rules(src):
    return {f.rule_id for f in A.analyze(src)}


def test_alias_resolution():
    assert "DG-CMD-01" in rules("import subprocess as sp\ndef f(x):\n    sp.run('ls ' + x, shell=True)\n")
    assert "DG-HASH-01" in rules("from hashlib import md5\nmd5(b'x')\n")
    assert "DG-HASH-01" not in rules("from hashlib import md5\nmd5(b'x', usedforsecurity=False)\n")


def test_def_use_resolution():
    src = "def f(cur, n):\n    q = f\"select * from t where n='{n}'\"\n    cur.execute(q)\n"
    assert "DG-SQL-01" in rules(src)
    safe = "def f(cur, n):\n    q = 'select * from t where n=?'\n    cur.execute(q, (n,))\n"
    assert "DG-SQL-01" not in rules(safe)


def test_augmented_assignment_and_self_reference():
    src = "def f(cur, n):\n    q = 'select 1'\n    q += n\n    cur.execute(q)\n"
    assert "DG-SQL-01" in rules(src)
    # self-referential assignment must not recurse forever
    rules("import os\ndef f(p, x):\n    p = os.path.join(p, x)\n    p = os.path.join(p, x)\n    open(p)\n")


def test_sanitizer_suppresses_path_traversal():
    vuln = "import os\ndef r(b, n):\n    p = os.path.join(b, n)\n    return open(p).read()\n"
    safe = ("import os\ndef r(b, n):\n    p = os.path.join(b, n)\n"
            "    if not os.path.realpath(p).startswith(b):\n        raise ValueError\n    return open(p).read()\n")
    assert "DG-PATH-01" in rules(vuln) and "DG-PATH-01" not in rules(safe)


def test_semantic_delta_ignores_legacy_and_catches_indirect():
    before = "import os\nimport hashlib\nV = True\nh = hashlib.md5(b'x')\ndef g(s, u):\n    return s.get(u, verify=V)\n"
    after = before.replace("V = True", "V = False")
    d = compute_diff(before, after)
    fb, fa = A.analyze(before), A.analyze(after)
    new = attribute("delta", fb, fa, d)
    assert [f.rule_id for f in new] == ["DG-TLS-01"]              # legacy MD5 not reported
    assert attribute("line", fb, fa, d) == []                    # unchanged sink line is missed by line mode
    assert {f.rule_id for f in attribute("file", fb, fa, d)} == {"DG-TLS-01", "DG-HASH-01"}


def test_regex_baseline_misses_alias():
    src = "import subprocess as sp\ndef f(x):\n    sp.run(x, shell=True)\n"
    assert not [f for f in RegexAnalyzer().analyze(src) if f.cwe == "CWE-78"]


def test_gate_and_repair_loop():
    before = "import yaml\n\ndef load(p):\n    return open(p).read()\n"
    after = "import yaml\n\ndef load(p):\n    return yaml.load(open(p).read(), Loader=yaml.Loader)\n"
    tests = "import target\n\ndef test_ok():\n    assert callable(target.load)\n"
    gate = Gate()
    assert gate.check(before, after, tests).verdict == REJECT
    res = repair_loop(gate, before, after, tests, strategies=[RuleRepair()])
    assert res.status == "REPAIRED" and "yaml.safe_load" in res.final_source
    assert res.final.verdict == ACCEPT


def test_repair_rejected_when_it_breaks_tests():
    before = "def ev(s):\n    return float(s)\n"
    after = "def ev(s):\n    return eval(s)\n"
    tests = "import target\n\ndef test_arith():\n    assert target.ev('2*3') == 6\n"
    res = repair_loop(Gate(), before, after, tests, strategies=[RuleRepair()])
    assert res.status == "UNRESOLVED" and "broke functional tests" in res.reason
