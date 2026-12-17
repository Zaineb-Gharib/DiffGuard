"""Lightweight AST-based security analyzer for Python (zero dependencies).

Design goals
------------
* Run in milliseconds on a single file so it can sit inside an editing loop.
* Resolve import aliases (``import subprocess as sp``) so that renaming does
  not hide a dangerous call -- the main weakness of pure regex scanners.
* A small, intra-procedural def-use resolution: a sink argument that is a
  variable is traced back to its latest assignment in the same scope (or a
  module-level constant).  This lets the analyzer see that
  ``cur.execute(query)`` became dangerous when the *line defining* ``query``
  was edited, even though the ``execute`` line itself did not change.
* Sanitizer awareness for path traversal: ``open(os.path.join(base, name))``
  is only reported when the enclosing function performs no path
  normalisation / containment check.
"""
from __future__ import annotations

import ast
import re
import warnings
from typing import Dict, List, Optional, Set, Tuple

from ..findings import Finding

# --------------------------------------------------------------------------
# Rule catalogue: rule_id -> (CWE, default severity, short description)
# --------------------------------------------------------------------------
RULES: Dict[str, Tuple[str, str, str]] = {
    "DG-CMD-01": ("CWE-78", "HIGH", "subprocess call with shell=True and a dynamic command"),
    "DG-CMD-02": ("CWE-78", "LOW", "subprocess call with shell=True and a constant command"),
    "DG-CMD-03": ("CWE-78", "HIGH", "os.system/os.popen with a dynamic command"),
    "DG-CMD-04": ("CWE-78", "LOW", "os.system/os.popen with a constant command"),
    "DG-SQL-01": ("CWE-89", "HIGH", "SQL statement built by string formatting/concatenation"),
    "DG-DES-01": ("CWE-502", "HIGH", "deserialization of untrusted data (pickle/marshal/shelve)"),
    "DG-DES-02": ("CWE-502", "HIGH", "yaml.load without a safe Loader"),
    "DG-EVAL-01": ("CWE-95", "HIGH", "eval/exec on a non-constant expression"),
    "DG-HASH-01": ("CWE-328", "MEDIUM", "weak hash function (MD5/SHA-1)"),
    "DG-SECRET-01": ("CWE-798", "HIGH", "hard-coded credential"),
    "DG-TLS-01": ("CWE-295", "HIGH", "TLS certificate verification disabled"),
    "DG-RAND-01": ("CWE-338", "MEDIUM", "non-cryptographic PRNG used for a security value"),
    "DG-TAR-01": ("CWE-22", "HIGH", "tarfile extraction without a member filter"),
    "DG-PATH-01": ("CWE-22", "HIGH", "file opened from a caller-controlled path without containment check"),
    "DG-XML-01": ("CWE-611", "MEDIUM", "XML parsed with a non-hardened parser"),
    "DG-TMP-01": ("CWE-377", "MEDIUM", "insecure temporary file (tempfile.mktemp)"),
    "DG-DBG-01": ("CWE-489", "MEDIUM", "Flask application run with debug=True"),
    "DG-PERM-01": ("CWE-732", "MEDIUM", "world-writable file permissions"),
    "DG-LOG-01": ("CWE-532", "MEDIUM", "sensitive value written to a log"),
    "DG-SSTI-01": ("CWE-1336", "HIGH", "template rendered from a dynamically built string"),
    "DG-XSS-01": ("CWE-79", "MEDIUM", "auto-escaping disabled or markup built from dynamic data"),
}

SUBPROCESS_FUNCS = {f"subprocess.{n}" for n in ("run", "call", "Popen", "check_output", "check_call")}
OS_SHELL_FUNCS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
DESER_FUNCS = {
    "pickle.loads", "pickle.load", "_pickle.loads", "_pickle.load", "cPickle.loads", "cPickle.load",
    "dill.loads", "dill.load", "marshal.loads", "marshal.load", "shelve.open",
}
XML_FUNCS = {
    *(f"xml.etree.ElementTree.{n}" for n in ("parse", "fromstring", "XML", "iterparse", "XMLParser")),
    *(f"xml.etree.cElementTree.{n}" for n in ("parse", "fromstring", "XML", "iterparse")),
    "xml.dom.minidom.parse", "xml.dom.minidom.parseString",
    "xml.sax.parse", "xml.sax.parseString", "xml.sax.make_parser",
    "lxml.etree.parse", "lxml.etree.fromstring", "lxml.etree.XML",
}
RANDOM_FUNCS = {f"random.{n}" for n in (
    "random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "uniform")}
PATH_SANITIZERS = {
    "os.path.realpath", "os.path.abspath", "os.path.normpath", "os.path.commonpath",
    "os.path.basename", "werkzeug.utils.secure_filename", "secure_filename",
}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "log"}

SECRET_NAME = re.compile(
    r"(?i)(^|_)(password|passwd|pwd|secret|api_?key|token|private_?key|access_?key|client_secret)s?($|_)")
SECURITY_CONTEXT = re.compile(
    r"(?i)(^|_)(token|password|passwd|secret|otp|nonce|salt|session|reset|pin|key)s?($|_)")
SENSITIVE_VALUE = re.compile(r"(?i)(password|passwd|pwd|secret|token|api_?key|credential)")


def _const_true(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and bool(node.value) is True


def _kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


class _ScopeInfo:
    def __init__(self, name: str, node: ast.AST):
        self.name = name
        self.node = node
        self.assigns: Dict[str, List[Tuple[int, ast.AST]]] = {}
        self.params: Set[str] = set()
        self.has_path_sanitizer = False


def _iter_scope_nodes(node: ast.AST):
    """Yield nodes belonging to the scope of `node` (not nested defs/classes)."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(n))


class AstAnalyzer:
    """Alias-, def-use- and sanitizer-aware AST security analyzer.

    The three precision features can be switched off individually for the
    ablation study: ``aliases`` (import-alias resolution), ``dataflow``
    (def-use resolution of sink arguments) and ``sanitizers`` (path
    containment checks suppress CWE-22 reports).
    """

    name = "ast"

    def __init__(self, aliases: bool = True, dataflow: bool = True, sanitizers: bool = True):
        self.options = dict(aliases=aliases, dataflow=dataflow, sanitizers=sanitizers)

    def analyze(self, source: str) -> List[Finding]:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(source)
        except SyntaxError as exc:
            return [Finding("DG-PARSE", "N/A", "LOW", exc.lineno or 0,
                            f"could not parse file: {exc.msg}", analyzer=self.name)]
        return _Run(source, tree, **self.options).findings


class _Run:
    def __init__(self, source: str, tree: ast.Module, aliases: bool = True, dataflow: bool = True,
                 sanitizers: bool = True):
        self.source = source
        self.tree = tree
        self.use_dataflow = dataflow
        self.use_sanitizers = sanitizers
        self.findings: List[Finding] = []
        self.aliases: Dict[str, str] = {}
        self.imported_roots: Set[str] = set()
        self._collect_imports()
        if not aliases:
            self.aliases = {}
        self.module_scope = self._build_scope("<module>", tree)
        self._walk_scope(self.module_scope, [])

    # ------------------------------------------------------------ setup ---
    def _collect_imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.imported_roots.add(a.name.split(".")[0])
                    if a.asname:
                        self.aliases[a.asname] = a.name
                    else:
                        root = a.name.split(".")[0]
                        self.aliases.setdefault(root, root)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.imported_roots.add(node.module.split(".")[0])
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def _build_scope(self, name: str, node: ast.AST) -> _ScopeInfo:
        s = _ScopeInfo(name, node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            for a in args.posonlyargs + args.args + args.kwonlyargs:
                s.params.add(a.arg)
            if args.vararg:
                s.params.add(args.vararg.arg)
            if args.kwarg:
                s.params.add(args.kwarg.arg)
        for n in _iter_scope_nodes(node):
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        s.assigns.setdefault(t.id, []).append((n.lineno, n.value))
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                s.assigns.setdefault(n.target.id, []).append((n.lineno, n.value))
            elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name):
                # x += <expr>  is modelled as  x = x + <expr>
                prev = ast.Name(id=n.target.id, ctx=ast.Load())
                prev._dg_line = n.lineno  # resolve to the value *before* this statement
                s.assigns.setdefault(n.target.id, []).append(
                    (n.lineno, ast.BinOp(left=prev, op=n.op, right=n.value)))
            elif isinstance(n, ast.Call):
                q = self.qualname(n.func)
                attr = n.func.attr if isinstance(n.func, ast.Attribute) else ""
                if q in PATH_SANITIZERS or attr in ("resolve", "is_relative_to", "relative_to") \
                        or q.endswith("secure_filename"):
                    s.has_path_sanitizer = True
        for entries in s.assigns.values():
            entries.sort(key=lambda e: e[0])
        return s

    def _walk_scope(self, scope: _ScopeInfo, names: List[str]) -> None:
        for n in _iter_scope_nodes(scope.node):
            if isinstance(n, ast.Call):
                self._check_call(n, scope)
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                self._check_assign(n, scope)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                child_names = names + [n.name]
                child = self._build_scope(".".join(child_names), n)
                # default arguments and decorators are evaluated in the parent scope
                self._walk_scope(child, child_names)

    # ------------------------------------------------------- utilities ---
    def qualname(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.qualname(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Call):
            return self.qualname(node.func) + "()"
        return ""

    def resolve(self, node: ast.AST, scope: _ScopeInfo, line: int, depth: int = 0) -> ast.AST:
        """Follow a variable back to its most recent assignment (bounded)."""
        if depth > 4 or not isinstance(node, ast.Name) or not self.use_dataflow:
            return node
        use_line = getattr(node, "_dg_line", line)
        scopes = (scope,) if scope is self.module_scope else (scope, self.module_scope)
        for s in scopes:
            entries = s.assigns.get(node.id)
            if s is scope:
                prior = [v for (ln, v) in entries or [] if ln < use_line]
            else:
                prior = [v for (_, v) in entries or []]
            if prior:
                # names inside the assigned value refer to definitions *before* that assignment
                ln, value = [(ln, v) for (ln, v) in (entries or []) if s is not scope or ln < use_line][-1]
                for n in ast.walk(value):
                    if isinstance(n, ast.Name) and getattr(n, "_dg_line", ln + 1) > ln:
                        n._dg_line = ln
                return self.resolve(value, s, use_line, depth + 1)
            if s is scope and node.id in scope.params:
                return node  # a parameter shadows module-level names
        return node

    def is_dynamic_str(self, node: ast.AST, scope: _ScopeInfo, line: int, _d: int = 0) -> bool:
        if _d > 12:
            return False
        node = self.resolve(node, scope, line)
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            left = self.resolve(node.left, scope, line)
            right = self.resolve(node.right, scope, line)
            strish = any(isinstance(x, ast.Constant) and isinstance(x.value, str) or isinstance(x, ast.JoinedStr)
                         for x in (left, right))
            const_both = all(isinstance(x, ast.Constant) for x in (left, right))
            return strish and not const_both or self.is_dynamic_str(left, scope, line, _d + 1) \
                or self.is_dynamic_str(right, scope, line, _d + 1)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("format", "join", "replace"):
            return any(not isinstance(self.resolve(a, scope, line), ast.Constant) for a in node.args) \
                or bool(node.keywords)
        return False

    def is_nonconstant(self, node: ast.AST, scope: _ScopeInfo, line: int, _d: int = 0) -> bool:
        if _d > 12:
            return True
        node = self.resolve(node, scope, line)
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, (ast.List, ast.Tuple)):
            return any(self.is_nonconstant(e, scope, line, _d + 1) for e in node.elts)
        return True

    def _emit(self, rule_id: str, node: ast.AST, scope: _ScopeInfo, detail: str = "",
              severity: Optional[str] = None) -> None:
        cwe, sev, desc = RULES[rule_id]
        snippet = ast.get_source_segment(self.source, node) or ""
        self.findings.append(Finding(
            rule_id=rule_id, cwe=cwe, severity=severity or sev, line=node.lineno,
            message=desc + (f": {detail}" if detail else ""), snippet=snippet,
            scope=scope.name, analyzer="ast"))

    # ----------------------------------------------------------- rules ---
    def _check_call(self, call: ast.Call, scope: _ScopeInfo) -> None:
        q = self.qualname(call.func)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        line = call.lineno
        first = call.args[0] if call.args else None

        # CWE-78 command injection
        if q in SUBPROCESS_FUNCS and _const_true(self.resolve(_kw(call, "shell") or ast.Constant(False), scope, line)):
            cmd = first if first is not None else _kw(call, "args")
            if cmd is not None and self.is_nonconstant(cmd, scope, line):
                self._emit("DG-CMD-01", call, scope, q)
            else:
                self._emit("DG-CMD-02", call, scope, q)
        elif q in OS_SHELL_FUNCS and first is not None:
            self._emit("DG-CMD-03" if self.is_nonconstant(first, scope, line) else "DG-CMD-04", call, scope, q)

        # CWE-89 SQL injection
        if attr in ("execute", "executemany", "executescript") and first is not None \
                and self.is_dynamic_str(first, scope, line):
            self._emit("DG-SQL-01", call, scope, attr)

        # CWE-502 unsafe deserialization
        if q in DESER_FUNCS:
            self._emit("DG-DES-01", call, scope, q)
        if q == "yaml.unsafe_load":
            self._emit("DG-DES-02", call, scope, q)
        elif q == "yaml.load":
            loader = _kw(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
            lq = self.qualname(loader) if loader is not None else ""
            if not lq.endswith("SafeLoader"):
                self._emit("DG-DES-02", call, scope, lq or "no Loader")

        # CWE-95 eval injection
        if q in ("eval", "exec", "builtins.eval", "builtins.exec") and first is not None \
                and self.is_nonconstant(first, scope, line):
            self._emit("DG-EVAL-01", call, scope, q)

        # CWE-328 weak hash
        weak = q in ("hashlib.md5", "hashlib.sha1") or (
            q == "hashlib.new" and isinstance(first, ast.Constant)
            and str(first.value).lower().replace("-", "") in ("md5", "sha1"))
        if weak:
            ufs = _kw(call, "usedforsecurity")
            if not (isinstance(ufs, ast.Constant) and ufs.value is False):
                self._emit("DG-HASH-01", call, scope, q)

        # CWE-295 TLS verification
        verify = _kw(call, "verify")
        if verify is not None:
            v = self.resolve(verify, scope, line)
            if isinstance(v, ast.Constant) and v.value is False:
                self._emit("DG-TLS-01", call, scope, "verify=False")
        if q in ("ssl._create_unverified_context",):
            self._emit("DG-TLS-01", call, scope, q)

        # CWE-338 weak randomness in security context
        if q in RANDOM_FUNCS and SECURITY_CONTEXT.search(scope.name.split(".")[-1] or ""):
            self._emit("DG-RAND-01", call, scope, q)

        # CWE-22 tar slip
        if attr in ("extractall", "extract") and "tarfile" in self.imported_roots \
                and _kw(call, "filter") is None:
            self._emit("DG-TAR-01", call, scope, attr)

        # CWE-22 path traversal through open()
        if q in ("open", "io.open", "builtins.open", "flask.send_file") and first is not None \
                and not (scope.has_path_sanitizer and self.use_sanitizers) and scope.params:
            p = self.resolve(first, scope, line)
            # only *constructed* paths (join / f-string / concatenation) that embed a parameter;
            # a bare ``open(path)`` is the caller's responsibility and would be far too noisy
            if not isinstance(p, ast.Name) and self._path_uses_param(p, scope, line):
                self._emit("DG-PATH-01", call, scope, q)

        # CWE-611 XML
        if q in XML_FUNCS:
            self._emit("DG-XML-01", call, scope, q)

        # CWE-377 temp file
        if q == "tempfile.mktemp":
            self._emit("DG-TMP-01", call, scope, q)

        # CWE-489 debug mode
        if attr == "run" and "flask" in self.imported_roots and _const_true(_kw(call, "debug")):
            self._emit("DG-DBG-01", call, scope, "debug=True")

        # CWE-732 permissions
        if q in ("os.chmod", "os.fchmod", "os.lchmod") or attr == "chmod":
            mode = _kw(call, "mode")
            if mode is None:
                mode = call.args[1] if q.startswith("os.") and len(call.args) > 1 else first if attr == "chmod" and not q.startswith("os.") else None
            if mode is not None:
                m = self.resolve(mode, scope, line)
                if isinstance(m, ast.Constant) and isinstance(m.value, int) and m.value & 0o002:
                    self._emit("DG-PERM-01", call, scope, oct(m.value))

        # CWE-532 sensitive data in logs
        if attr in LOG_METHODS and (q.startswith("logging.") or "log" in q.split(".")[0].lower()):
            for a in list(call.args) + [k.value for k in call.keywords]:
                if self._mentions_sensitive(a):
                    self._emit("DG-LOG-01", call, scope, attr)
                    break

        # CWE-1336 / CWE-79 templates
        if q in ("flask.render_template_string", "jinja2.Template", "jinja2.environment.Template") \
                and first is not None and self.is_dynamic_str(first, scope, line):
            self._emit("DG-SSTI-01", call, scope, q)
        if q in ("jinja2.Environment",):
            ae = _kw(call, "autoescape")
            if isinstance(ae, ast.Constant) and ae.value is False:
                self._emit("DG-XSS-01", call, scope, "autoescape=False")
        if q in ("markupsafe.Markup", "flask.Markup") and first is not None \
                and self.is_dynamic_str(first, scope, line):
            self._emit("DG-XSS-01", call, scope, q)

    def _path_uses_param(self, node: ast.AST, scope: _ScopeInfo, line: int, _d: int = 0) -> bool:
        if _d > 12:
            return False
        node = self.resolve(node, scope, line)
        if isinstance(node, ast.Name):
            return node.id in scope.params
        if isinstance(node, ast.Call) and self.qualname(node.func) in ("os.path.join", "posixpath.join"):
            return any(self._path_uses_param(a, scope, line, _d + 1) for a in node.args[1:])
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) and self._path_uses_param(v.value, scope, line, _d + 1)
                       for v in node.values)
        if isinstance(node, ast.BinOp):
            return self._path_uses_param(node.left, scope, line, _d + 1) or self._path_uses_param(node.right, scope, line, _d + 1)
        return False

    def _mentions_sensitive(self, node: ast.AST) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and SENSITIVE_VALUE.search(n.id):
                return True
            if isinstance(n, ast.Attribute) and SENSITIVE_VALUE.search(n.attr):
                return True
        return False

    def _check_assign(self, node: ast.AST, scope: _ScopeInfo) -> None:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        text = value.value
        if len(text) < 6 or text.strip() in ("", "changeme", "CHANGE_ME", "<redacted>"):
            return
        for t in targets:
            name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
            if name and SECRET_NAME.search(name):
                self._emit("DG-SECRET-01", node, scope, name)
                return
