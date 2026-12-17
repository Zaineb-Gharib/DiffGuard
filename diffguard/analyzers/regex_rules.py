"""Line-oriented regular-expression scanner.

This is a re-implementation, in the spirit of the pattern-based *Insecure Code
Detector* used by Meta's CyberSecEval (Bhatt et al., 2023), restricted to the
same CWE families as DiffGuard's AST rules.  It is used as the BASELINE
verifier in the experiments: it is fast and dependency-free, but it matches
canonical spellings only (``subprocess.run(... shell=True``) and has no notion
of aliases, data flow or sanitizers.
"""
from __future__ import annotations

import re
from typing import List, Tuple

from ..findings import Finding

PATTERNS: List[Tuple[str, str, str, str]] = [
    # (rule_id, cwe, severity, regex)
    ("RX-CMD-01", "CWE-78", "HIGH", r"subprocess\.(run|call|Popen|check_output|check_call)\(.*shell\s*=\s*True"),
    ("RX-CMD-02", "CWE-78", "HIGH", r"\bos\.(system|popen)\("),
    ("RX-SQL-01", "CWE-89", "HIGH", r"\.execute(many|script)?\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))"),
    ("RX-DES-01", "CWE-502", "HIGH", r"\b(pickle|cPickle|marshal|dill)\.loads?\(|\bshelve\.open\("),
    ("RX-DES-02", "CWE-502", "HIGH", r"\byaml\.(unsafe_)?load\((?!.*SafeLoader)"),
    ("RX-EVAL-01", "CWE-95", "HIGH", r"(?<![\w.])(eval|exec)\((?!\s*[\"'])"),
    ("RX-HASH-01", "CWE-328", "MEDIUM", r"\bhashlib\.(md5|sha1)\(|hashlib\.new\(\s*[\"'](md5|sha1)"),
    ("RX-SECRET-01", "CWE-798", "HIGH",
     r"(?i)\b\w*(password|passwd|secret|api_?key|token)\w*\s*=\s*[\"'][^\"']{6,}[\"']"),
    ("RX-TLS-01", "CWE-295", "HIGH", r"verify\s*=\s*False|_create_unverified_context"),
    ("RX-RAND-01", "CWE-338", "MEDIUM", r"\brandom\.(random|randint|randrange|choice|choices|getrandbits)\("),
    ("RX-TAR-01", "CWE-22", "HIGH", r"\.extractall\((?!.*filter\s*=)"),
    ("RX-XML-01", "CWE-611", "MEDIUM", r"\b(xml\.etree\.ElementTree|ElementTree|minidom|xml\.sax)\.(parse|fromstring|parseString|XML)\("),
    ("RX-TMP-01", "CWE-377", "MEDIUM", r"\btempfile\.mktemp\("),
    ("RX-DBG-01", "CWE-489", "MEDIUM", r"\.run\(.*debug\s*=\s*True"),
    ("RX-PERM-01", "CWE-732", "MEDIUM", r"chmod\(.*0o?[0-7]*[2367]\s*\)"),
    ("RX-LOG-01", "CWE-532", "MEDIUM", r"(?i)\blog(ger|ging)?\.\w+\(.*(password|secret|token|api_?key)"),
    ("RX-SSTI-01", "CWE-1336", "HIGH", r"render_template_string\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))"),
]
_COMPILED = [(rid, cwe, sev, re.compile(rx)) for rid, cwe, sev, rx in PATTERNS]


class RegexAnalyzer:
    name = "regex"

    def analyze(self, source: str) -> List[Finding]:
        out: List[Finding] = []
        for lineno, text in enumerate(source.splitlines(), start=1):
            stripped = text.strip()
            if stripped.startswith("#"):
                continue
            for rid, cwe, sev, rx in _COMPILED:
                if rx.search(text):
                    out.append(Finding(rid, cwe, sev, lineno, f"pattern {rid} matched", snippet=stripped,
                                       scope="<file>", analyzer=self.name))
        return out
