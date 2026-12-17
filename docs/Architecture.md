# Technical architecture

DiffGuard evaluates a candidate change between two Python modules. It combines static finding attribution with optional functional tests and returns a verdict, not a proof of security.

| Component | Implementation |
|---|---|
| Command-line interface | [cli.py](../diffguard/cli.py) |
| AST rules | [ast_rules.py](../diffguard/analyzers/ast_rules.py) |
| Finding fingerprints | [findings.py](../diffguard/findings.py) |
| Attribution strategies | [delta.py](../diffguard/delta.py) |
| Verification gate | [gate.py](../diffguard/gate.py) |
| Functional test runner | [testrunner.py](../diffguard/testrunner.py) |
| Repair strategies | [repair.py](../diffguard/repair.py) |

## Analysis and attribution

The AST analyzer resolves import aliases, bounded intra-procedural def-use chains, and selected sanitizers. A finding carries a rule ID, CWE, severity, location, snippet and scope.

The fingerprint is the first 16 hexadecimal characters of SHA-1 over the rule ID, scope and whitespace-normalized snippet, separated by vertical bars. It excludes line numbers.

```mermaid
flowchart TD
  B[Base module] --> FB[Base findings]
  A[Candidate module] --> FA[Candidate findings]
  FB --> D[Multiset comparison]
  FA --> D
  D --> N[New findings]
  D --> F[Removed findings]
  N --> G[Gate]
  A --> T[Optional tests]
  T --> G
```

The multiset difference preserves multiplicity, suppresses matching existing findings, and can identify newly reported findings on unchanged lines. Scope renames and snippet changes can alter fingerprints.

Attribution modes: **file** reports all candidate findings, **line** reports findings intersecting changed lines, and **delta** compares finding multisets.

## Verification and repair

At the default MEDIUM threshold:

- REJECT: new blocking findings or failed supplied tests.
- WARN: new nonblocking findings.
- ACCEPT: no new findings and no supplied tests fail.

Without tests, functional correctness is not established. Check/git returns exit code 1 for REJECT. Global CLI options precede subcommands.

Rule-guided repair proposals are rechecked against the base through the same gate. The default iteration budget is three; continuing requires progress on blocking findings and functional tests must not fail. The optional LLM repair interface was not evaluated in the recorded experiments.

## Security boundary

DiffGuard is a heuristic, intra-procedural analyzer. Sanitizer and allow-list recognition is incomplete. The subprocess test runner is not a security sandbox. Execute only trusted code or use an appropriately isolated environment without secrets or network access. Existing vulnerabilities can remain even when the gate accepts an edit.
