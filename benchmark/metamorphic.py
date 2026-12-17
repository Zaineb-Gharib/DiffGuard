"""Semantics-preserving (metamorphic) rewrites of vulnerable edits.

The transformations are generic and analyzer-agnostic; they model stylistic
variation that different LLMs (or the same LLM at a different temperature)
produce for the same request:

* ``alias``  -- ``import M``  becomes ``import M as _M_mod`` and every ``M.``
               reference is renamed;
* ``hoist``  -- on the lines changed by the edit, the first argument of a call
               that is built inline (f-string, concatenation or nested call) is
               moved into a temporary variable on the previous line;
* ``alias+hoist`` -- both.

A rewritten case is kept only if it differs from the original and still
passes the functional tests (semantic preservation is checked, not assumed).
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from diffguard.delta import compute_diff


def alias_imports(src: str) -> Optional[str]:
    tree = ast.parse(src)
    mods = []
    for n in tree.body:
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname is None and "." not in a.name:
                    mods.append(a.name)
    if not mods:
        return None
    out = src
    for m in mods:
        alias = f"_{m}_mod"
        out = re.sub(rf"^(\s*)import {m}\s*$", rf"\1import {m} as {alias}", out, flags=re.M)
        out = re.sub(rf"(?<![\w.\"']){m}\.", f"{alias}.", out)
    return out if out != src else None


def _hoistable(call: ast.Call) -> bool:
    return bool(call.args) and isinstance(call.args[0], (ast.JoinedStr, ast.BinOp, ast.Call))


def hoist_arguments(before: str, after: str) -> Optional[str]:
    changed = compute_diff(before, after).changed_lines
    tree = ast.parse(after)
    lines = after.splitlines(keepends=True)
    edits = []  # (stmt_lineno, indent, expr_src, (lineno, col, end_lineno, end_col))
    counter = 0
    for stmt in ast.walk(tree):
        if not isinstance(stmt, (ast.Expr, ast.Assign, ast.Return, ast.With)) or stmt.lineno not in changed:
            continue
        roots = [i.context_expr for i in stmt.items] if isinstance(stmt, ast.With) else [stmt.value]
        target = None
        for r in roots:
            for n in ast.walk(r):
                if isinstance(n, ast.Call) and _hoistable(n) and n.lineno == stmt.lineno:
                    target = n
                    break
            if target:
                break
        if target is None:
            continue
        arg = target.args[0]
        if arg.lineno != arg.end_lineno:
            continue
        indent = re.match(r"\s*", lines[stmt.lineno - 1]).group(0)
        edits.append((stmt.lineno, indent, ast.get_source_segment(after, arg), arg))
    if not edits:
        return None
    for lineno, indent, expr, arg in sorted(edits, key=lambda e: -e[0]):
        counter += 1
        var = f"_arg{counter}"
        line = lines[lineno - 1]
        b = line.encode("utf-8")
        new_line = (b[:arg.col_offset] + var.encode() + b[arg.end_col_offset:]).decode("utf-8")
        lines[lineno - 1] = f"{indent}{var} = {expr}\n" + new_line
    return "".join(lines)


def variants(case: dict):
    """Yield (transform_name, new_after) for a vulnerable case."""
    a = alias_imports(case["after"])
    h = hoist_arguments(case["before"], case["after"])
    if a:
        yield "alias", a
    if h:
        yield "hoist", h
    if h:
        ah = alias_imports(h)
        if ah and ah not in (a, h):
            yield "alias+hoist", ah
