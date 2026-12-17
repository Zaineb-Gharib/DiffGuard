"""Sanity-check DGBench-Edit: tests must pass exactly for functional variants."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from benchmark.scenarios import iter_cases
from diffguard.testrunner import run_tests

bad = 0
for c in iter_cases():
    r = run_tests(c["after"], c["tests"], c["env"])
    ok = r.ok == c["functional"]
    bad += not ok
    print(("OK  " if ok else "BAD ") + f"{c['case_id']:<16} tests_ok={r.ok} {r.errors[:1] if not r.ok else ''}")
print("cases with wrong functional label:", bad)

# ---- security oracles must fail exactly for vulnerable variants ----
from benchmark.security_oracles import SEC_TESTS
bad2 = 0
for c in iter_cases():
    st = SEC_TESTS.get(c["scenario"])
    if not st:
        continue
    r = run_tests(c["after"], st, c["env"])
    ok = (not r.ok) == c["vuln"]
    bad2 += not ok
    print(("OK  " if ok else "BAD ") + f"SEC {c['case_id']:<16} secure={r.ok} {r.errors[:1] if not r.ok else ''}")
print("cases whose security oracle disagrees with the label:", bad2)
sys.exit(1 if (bad or bad2) else 0)
