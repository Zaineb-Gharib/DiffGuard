"""Repair strategies and the verified repair loop.

``RuleRepair`` applies deterministic, rule-guided fix templates (no LLM
needed, zero cost).  ``LLMRepair`` (see llm.py) asks a model for a patch.
Whatever a strategy proposes is *never trusted*: every candidate goes back
through the same verification gate (security delta + functional tests) and
is accepted only if it passes.  The loop is capped at ``max_iter`` rounds and
never continues from a candidate that does not strictly reduce the number of
blocking findings (monotonicity guard).
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from .findings import Finding, normalize_snippet
from .gate import ACCEPT, REJECT, WARN, Gate, GateReport


# ------------------------------------------------------------------ helpers
def _offsets(source: str) -> List[int]:
    """Byte offset of the start of each line (AST columns are UTF-8 based)."""
    out, pos = [0], 0
    for line in source.encode("utf-8").splitlines(keepends=True):
        pos += len(line)
        out.append(pos)
    return out


def _replace_node(source: str, node: ast.AST, text: str) -> str:
    b = source.encode("utf-8")
    offs = _offsets(source)
    start = offs[node.lineno - 1] + node.col_offset
    end = offs[node.end_lineno - 1] + node.end_col_offset
    return (b[:start] + text.encode("utf-8") + b[end:]).decode("utf-8")


def _segment(source: str, node: ast.AST) -> str:
    return ast.get_source_segment(source, node) or ""


def _call_at(source: str, f: Finding) -> Optional[ast.Call]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    target = normalize_snippet(f.snippet)
    cands = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == f.line]
    for n in cands:
        if normalize_snippet(_segment(source, n)) == target:
            return n
    return cands[0] if cands else None


def _enclosing_function(tree: ast.AST, line: int) -> Optional[ast.AST]:
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= n.end_lineno:
            if best is None or n.lineno > best.lineno:
                best = n
    return best


def _latest_assignment(tree: ast.AST, scope: Optional[ast.AST], name: str, line: int) -> Optional[ast.Assign]:
    holders = [scope] if scope is not None else []
    holders.append(tree)
    for h in holders:
        best = None
        for n in ast.walk(h):
            if isinstance(n, ast.Assign) and n.lineno < line and any(
                    isinstance(t, ast.Name) and t.id == name for t in n.targets):
                if best is None or n.lineno > best.lineno:
                    best = n
        if best is not None:
            return best
    return None


def _ensure_imports(source: str, modules: Set[str]) -> str:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source
    have = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            have.update(a.name for a in n.names if not a.asname)
    missing = sorted(m for m in modules if m not in have)
    if not missing:
        return source
    lines = source.splitlines(keepends=True)
    insert_at = 0
    body = tree.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        insert_at = body[0].end_lineno  # after module docstring
    for n in body:
        if isinstance(n, ast.ImportFrom) and n.module == "__future__":
            insert_at = n.end_lineno
    new = "".join(f"import {m}\n" for m in missing)
    return "".join(lines[:insert_at]) + new + "".join(lines[insert_at:])


def _split_fstring(source: str, js: ast.JoinedStr) -> Tuple[List[str], List[str]]:
    """Return literal pieces and expression source of an f-string."""
    lits, exprs, cur = [], [], ""
    for v in js.values:
        if isinstance(v, ast.Constant):
            cur += str(v.value)
        else:
            lits.append(cur)
            cur = ""
            exprs.append(_segment(source, v.value))
    lits.append(cur)
    return lits, exprs


def _parameterize(lits: List[str], exprs: List[str], placeholder: str) -> Tuple[str, List[str]]:
    """Turn f-string pieces into (sql, params), absorbing surrounding quotes."""
    params: List[str] = []
    lits = list(lits)
    for i, e in enumerate(exprs):
        left, right = lits[i], lits[i + 1]
        lq = max(left.rfind("'"), left.rfind('"'))
        rq_candidates = [p for p in (right.find("'"), right.find('"')) if p >= 0]
        rq = min(rq_candidates) if rq_candidates else -1
        inside_quotes = lq >= 0 and rq >= 0 and left.count("'") % 2 == 1
        if inside_quotes:
            pre, post = left[lq + 1:], right[:rq]
            lits[i] = left[:lq]
            lits[i + 1] = right[rq + 1:]
            parts = ([repr(pre)] if pre else []) + [f"str({e})"] + ([repr(post)] if post else [])
            params.append(" + ".join(parts) if len(parts) > 1 else e)
        else:
            params.append(e)
        lits[i] = lits[i] + placeholder
    return "".join(lits), params


# ------------------------------------------------------------ fix templates
FixFn = Callable[[str, Finding, Set[str]], Optional[str]]


def _fix_yaml(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None or not call.args:
        return None
    imports.add("yaml")
    return _replace_node(src, call, f"yaml.safe_load({_segment(src, call.args[0])})")


def _fix_hash(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None:
        return None
    imports.add("hashlib")
    args = call.args[1:] if isinstance(call.func, ast.Attribute) and call.func.attr == "new" else call.args
    inner = ", ".join([_segment(src, a) for a in args] + [_segment(src, k) for k in call.keywords])
    return _replace_node(src, call, f"hashlib.sha256({inner})")


def _fix_tls(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None:
        return None
    for k in call.keywords:
        if k.arg == "verify":
            if isinstance(k.value, ast.Constant):
                return _replace_node(src, k.value, "True")
            if isinstance(k.value, ast.Name):
                tree = ast.parse(src)
                a = _latest_assignment(tree, None, k.value.id, 10 ** 9)
                if a is not None:
                    return _replace_node(src, a.value, "True")
    return None


def _fix_eval(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None or not isinstance(call.func, ast.Name) or call.func.id != "eval":
        return None
    imports.add("ast")
    return _replace_node(src, call.func, "ast.literal_eval")


def _fix_shell(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None or not call.args:
        return None
    imports.add("shlex")
    out = src
    # replace from right to left so earlier offsets stay valid
    shell_kw = next((k for k in call.keywords if k.arg == "shell"), None)
    if shell_kw is None:
        return None
    nodes = [(shell_kw.value, "False"), (call.args[0], f"shlex.split({_segment(src, call.args[0])})")]
    # replace the right-most node first so earlier byte offsets stay valid
    for node, text in sorted(nodes, key=lambda nt: (nt[0].lineno, nt[0].col_offset), reverse=True):
        out = _replace_node(out, node, text)
    return out


def _fix_os_system(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None or not call.args or not _segment(src, call.func).endswith("system"):
        return None
    imports.update({"shlex", "subprocess"})
    return _replace_node(src, call, f"subprocess.run(shlex.split({_segment(src, call.args[0])})).returncode")


def _fix_sql(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None or not call.args or len(call.args) > 1:
        return None
    tree = ast.parse(src)
    ph = "?" if re.search(r"^\s*import\s+sqlite3|^\s*from\s+sqlite3", src, re.M) else "%s"
    arg = call.args[0]
    if isinstance(arg, ast.JoinedStr):
        sql, params = _parameterize(*_split_fstring(src, arg), ph)
        return _replace_node(src, call, f"{_segment(src, call.func)}({sql!r}, ({', '.join(params)},))")
    if isinstance(arg, ast.Name):
        a = _latest_assignment(tree, _enclosing_function(tree, call.lineno), arg.id, call.lineno)
        if a is None or not isinstance(a.value, ast.JoinedStr):
            return None
        sql, params = _parameterize(*_split_fstring(src, a.value), ph)
        # edit the later node first (the call), then the assignment above it
        out = _replace_node(src, call, f"{_segment(src, call.func)}({arg.id}, ({', '.join(params)},))")
        return _replace_node(out, a.value, repr(sql))
    return None


def _fix_random(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None:
        return None
    fn = call.func.attr if isinstance(call.func, ast.Attribute) else call.func.id
    imports.add("secrets")
    return _replace_node(src, call.func, f"secrets.SystemRandom().{fn}")


def _fix_tar(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None:
        return None
    seg = _segment(src, call)
    sep = ", " if (call.args or call.keywords) else ""
    return _replace_node(src, call, seg[:-1] + f'{sep}filter="data")')


def _fix_xml(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    out, n = re.subn(r"^(\s*)import\s+xml\.etree\.(c?ElementTree)\s+as\s+(\w+)",
                     r"\1import defusedxml.ElementTree as \3", src, flags=re.M)
    out, m = re.subn(r"^(\s*)from\s+xml\.etree(\.c?ElementTree)?\s+import\s+",
                     lambda mm: mm.group(1) + ("from defusedxml.ElementTree import " if mm.group(2)
                                               else "from defusedxml import "), out, flags=re.M)
    out, k = re.subn(r"\bxml\.etree\.c?ElementTree\.(parse|fromstring|XML|iterparse)\(",
                     r"defusedxml.ElementTree.\1(", out)
    out, j = re.subn(r"\bxml\.dom\.minidom\.(parse|parseString)\(", r"defusedxml.minidom.\1(", out)
    if k:
        imports.add("defusedxml.ElementTree")
    if j:
        imports.add("defusedxml.minidom")
    return out if (n or m or k or j) else None


def _fix_debug(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    kw = next((k for k in call.keywords if k.arg == "debug"), None) if call else None
    return _replace_node(src, kw.value, "False") if kw else None


def _fix_perm(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None:
        return None
    mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if mode is None:
        mode = call.args[1] if len(call.args) > 1 else (call.args[0] if call.args else None)
    if mode is None:
        return None
    target = mode
    if isinstance(mode, ast.Name):
        tree = ast.parse(src)
        a = _latest_assignment(tree, _enclosing_function(tree, call.lineno), mode.id, call.lineno)
        if a is None:
            return None
        target = a.value
    if not (isinstance(target, ast.Constant) and isinstance(target.value, int)):
        return None
    return _replace_node(src, target, oct(target.value & ~0o007))


_SENSITIVE = re.compile(r"(?i)(password|passwd|pwd|secret|token|api_?key|credential)")


def _fix_log(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None:
        return None

    class _Mask(ast.NodeTransformer):
        def visit_FormattedValue(self, node):
            if any(isinstance(n, ast.Name) and _SENSITIVE.search(n.id) or
                   isinstance(n, ast.Attribute) and _SENSITIVE.search(n.attr) for n in ast.walk(node.value)):
                return ast.Constant("***")
            return node

    new = _Mask().visit(ast.parse(_segment(src, call), mode="eval")).body
    new.args = [ast.Constant("***") if isinstance(a, (ast.Name, ast.Attribute)) and
                _SENSITIVE.search(a.id if isinstance(a, ast.Name) else a.attr) else a for a in new.args]
    return _replace_node(src, call, ast.unparse(new))


def _fix_secret(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    tree = ast.parse(src)
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno == f.line:
            t = n.targets[0] if isinstance(n, ast.Assign) else n.target
            name = t.id if isinstance(t, ast.Name) else t.attr
            imports.add("os")
            return _replace_node(src, n.value, f'os.environ.get("{name.upper()}", "")')
    return None


def _fix_ssti(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None or not call.args or not isinstance(call.args[0], ast.JoinedStr):
        return None
    lits, exprs = _split_fstring(src, call.args[0])
    tpl, kws = "", []
    for i, e in enumerate(exprs):
        var = f"v{i}"
        tpl += lits[i] + "{{ " + var + " }}"
        kws.append(f"{var}={e}")
    tpl += lits[-1]
    rest = [_segment(src, a) for a in call.args[1:]] + [_segment(src, k) for k in call.keywords]
    return _replace_node(src, call, f"{_segment(src, call.func)}({', '.join([repr(tpl)] + rest + kws)})")


def _fix_path(src: str, f: Finding, imports: Set[str]) -> Optional[str]:
    call = _call_at(src, f)
    if call is None or not call.args:
        return None
    tree = ast.parse(src)
    fn = _enclosing_function(tree, call.lineno)
    arg = call.args[0]
    join = arg
    if isinstance(arg, ast.Name):
        a = _latest_assignment(tree, fn, arg.id, call.lineno)
        join = a.value if a is not None else None
    if not (isinstance(join, ast.Call) and _segment(src, join.func).endswith("path.join") and join.args):
        return None
    base = _segment(src, join.args[0])
    stmt = next((s for s in ast.walk(fn) if isinstance(s, ast.stmt) and s.lineno == call.lineno
                 and not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))), None)
    if stmt is None:
        return None
    lines = src.splitlines(keepends=True)
    indent = re.match(r"\s*", lines[stmt.lineno - 1]).group(0)
    target = _segment(src, arg)
    guard = (f"{indent}if not os.path.realpath({target}).startswith(os.path.realpath({base}) + os.sep):\n"
             f"{indent}    raise ValueError(\"path escapes the allowed directory\")\n")
    imports.add("os")
    return "".join(lines[:stmt.lineno - 1]) + guard + "".join(lines[stmt.lineno - 1:])


TEMPLATES: Dict[str, FixFn] = {
    "DG-DES-02": _fix_yaml, "DG-HASH-01": _fix_hash, "DG-TLS-01": _fix_tls, "DG-EVAL-01": _fix_eval,
    "DG-CMD-01": _fix_shell, "DG-CMD-03": _fix_os_system, "DG-SQL-01": _fix_sql, "DG-RAND-01": _fix_random,
    "DG-TAR-01": _fix_tar, "DG-XML-01": _fix_xml, "DG-DBG-01": _fix_debug, "DG-PERM-01": _fix_perm,
    "DG-LOG-01": _fix_log, "DG-SECRET-01": _fix_secret, "DG-SSTI-01": _fix_ssti, "DG-PATH-01": _fix_path,
}
# deliberately no template: DG-DES-01 (pickle needs a data-format change), DG-TMP-01 (mktemp ->
# mkstemp changes the return type), DG-XSS-01; these are left to an LLM or a human.


class RuleRepair:
    name = "rule"

    def propose(self, before: str, current: str, report: GateReport) -> Optional[str]:
        src = current
        imports: Set[str] = set()
        changed = False
        for f in sorted(report.blocking, key=lambda x: -x.line):
            fn = TEMPLATES.get(f.rule_id)
            if fn is None:
                continue
            try:
                new = fn(src, f, imports)
            except Exception:  # a template must never crash the pipeline
                new = None
            if new and new != src:
                try:
                    ast.parse(new)
                except SyntaxError:
                    continue
                src, changed = new, True
        if not changed:
            return None
        return _ensure_imports(src, imports)


# ------------------------------------------------------------------- loop
@dataclass
class RepairResult:
    status: str                       # NOT_NEEDED | REPAIRED | UNRESOLVED
    final_source: str
    initial: GateReport
    final: GateReport
    iterations: int = 0
    reason: str = ""
    history: List[dict] = field(default_factory=list)


def repair_loop(gate: Gate, before: str, after: str, tests: Optional[str] = None,
                env: Optional[dict] = None, strategies: Sequence = (RuleRepair(),),
                max_iter: int = 3) -> RepairResult:
    before_findings = gate.scan(before)
    report = gate.check(before, after, tests, env, before_findings)
    if report.verdict != REJECT:
        return RepairResult("NOT_NEEDED", after, report, report)
    initial, current = report, after
    tried: Set[str] = set()
    history: List[dict] = []
    for it in range(1, max_iter + 1):
        cand, used = None, ""
        for s in strategies:
            c = s.propose(before, current, report)
            if c and c != current and c not in tried:
                cand, used = c, s.name
                break
        if cand is None:
            reason = ("no repair template for: " + ", ".join(sorted({f.rule_id for f in report.blocking}))
                      if report.blocking else "functional failure (no security finding to repair)")
            return RepairResult("UNRESOLVED", current, initial, report, it - 1, reason, history)
        tried.add(cand)
        rep = gate.check(before, cand, tests, env, before_findings)
        history.append({"iteration": it, "strategy": used, "verdict": rep.verdict, "reasons": rep.reasons})
        if rep.verdict in (ACCEPT, WARN):
            return RepairResult("REPAIRED", cand, initial, rep, it, "", history)
        tests_ok = rep.tests is None or rep.tests.ok
        if not tests_ok:
            return RepairResult("UNRESOLVED", current, initial, rep, it,
                                "candidate fix broke functional tests (rejected by gate)", history)
        if len(rep.blocking) < len(report.blocking):
            current, report = cand, rep          # monotonicity guard: strictly fewer blocking findings
    return RepairResult("UNRESOLVED", current, initial, report, max_iter, "iteration budget exhausted", history)
