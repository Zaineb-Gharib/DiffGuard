# Manual audit of 30 random DiffGuard alerts on the CPython 3.13 standard library

Sample: 30 of the 122 MEDIUM/HIGH alerts produced by the AST analyzer on 540 stdlib
files (279k LOC; `test/`, `idlelib/`, `lib2to3/` and third-party packages excluded),
drawn with `random.seed(2026)`. Each alert was judged by reading the code:

* **correct match** - the rule fired on exactly the construct it describes
  (e.g. `eval` on a non-constant, `shell=True` with a dynamic command). In the standard
  library these are almost always *intentional* (debuggers, code generators), i.e. correct
  but not actionable - the classic SAST situation.
* **misfire** - the rule's heuristic is wrong for this code.

| # | Rule | Location | Verdict |
|---|------|----------|---------|
| 1 | DG-EVAL-01 | dataclasses.py:498 | correct match (code generation) |
| 2 | DG-SECRET-01 | email/_header_value_parser.py:631 | **misfire** (`token_type = 'local-part'`) |
| 3 | DG-DES-01 | importlib/_bootstrap_external.py:781 | correct match (trusted bytecode) |
| 4 | DG-EVAL-01 | inspect.py:294 | correct match |
| 5 | DG-EVAL-01 | pdb.py:1809 | correct match (debugger) |
| 6 | DG-PATH-01 | turtle.py:3851 | correct match (path built from argument) |
| 7 | DG-EVAL-01 | code.py:92 | correct match (REPL) |
| 8 | DG-EVAL-01 | typing.py:1077 | correct match |
| 9 | DG-SECRET-01 | email/_header_value_parser.py:412 | **misfire** (`token_type`) |
| 10 | DG-CMD-01 | os.py:1025 | correct match (`os.popen` is a shell API) |
| 11 | DG-EVAL-01 | pdb.py:733 | correct match |
| 12 | DG-EVAL-01 | logging/config.py:161 | correct match (config files are code) |
| 13 | DG-SECRET-01 | email/_header_value_parser.py:886 | **misfire** (`token_type`) |
| 14 | DG-SQL-01 | sqlite3/dump.py:94 | correct match (dynamic SQL, identifiers escaped) |
| 15 | DG-EVAL-01 | multiprocessing/managers.py:977 | correct match |
| 16 | DG-EVAL-01 | logging/config.py:159 | correct match |
| 17 | DG-EVAL-01 | pydoc.py:2072 | correct match |
| 18 | DG-SQL-01 | sqlite3/dump.py:85 | correct match (dynamic SQL) |
| 19 | DG-SQL-01 | sqlite3/dump.py:56 | correct match (dynamic SQL) |
| 20 | DG-CMD-01 | imaplib.py:1493 | correct match (`shell=True`, configurable command) |
| 21 | DG-TAR-01 | shutil.py:1262 | **misfire** (receiver is a `zipfile.ZipFile`) |
| 22 | DG-DES-01 | trace.py:175 | correct match |
| 23 | DG-EVAL-01 | optparse.py:879 | correct match |
| 24 | DG-SECRET-01 | email/_header_value_parser.py:900 | **misfire** (`token_type`) |
| 25 | DG-SECRET-01 | email/_header_value_parser.py:473 | **misfire** (`token_type`) |
| 26 | DG-CMD-03 | _aix_support.py:23 | correct match |
| 27 | DG-EVAL-01 | pdb.py:725 | correct match |
| 28 | DG-EVAL-01 | bdb.py:700 | correct match |
| 29 | DG-EVAL-01 | collections/__init__.py:444 | correct match (namedtuple) |
| 30 | DG-SECRET-01 | email/_header_value_parser.py:538 | **misfire** (`token_type`) |

**Result:** 23/30 (77%) correct matches, 7/30 misfires with two root causes:
(i) the credential-name heuristic treats `token_type` as a secret (6 alerts) and
(ii) the tar rule does not check that the receiver comes from `tarfile.open` (1 alert).
Both are fixable (exclude `*_type`/`*_name` suffixes; type the receiver), but were left
unchanged so that the reported benchmark numbers come from the rules as evaluated.
