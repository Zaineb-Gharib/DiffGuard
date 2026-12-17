"""Optional LLM components (editor and repair strategy).

Works with any OpenAI-compatible chat endpoint, including a local Ollama
server (``ollama serve``; base URL http://localhost:11434/v1) or a hosted API
such as DeepSeek.  Configure with environment variables::

    DG_LLM_BASE_URL   default http://localhost:11434/v1
    DG_LLM_MODEL      default qwen2.5-coder:7b
    DG_LLM_API_KEY    default "ollama"

The LLM is only ever a *proposer*: every patch it returns is re-verified by
the gate, so a wrong or insecure answer cannot slip through.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Optional

from .gate import GateReport

_CODE = re.compile(r"```(?:python)?\s*\n(.*?)```", re.S)


def chat(prompt: str, system: str = "You are a careful senior Python engineer.",
         temperature: float = 0.0, timeout: float = 120.0) -> str:
    base = os.environ.get("DG_LLM_BASE_URL", "http://localhost:11434/v1").rstrip("/")
    body = json.dumps({
        "model": os.environ.get("DG_LLM_MODEL", "qwen2.5-coder:7b"),
        "temperature": temperature,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
    }).encode("utf-8")
    req = urllib.request.Request(f"{base}/chat/completions", data=body, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {os.environ.get('DG_LLM_API_KEY', 'ollama')}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"]


def extract_code(text: str) -> Optional[str]:
    m = _CODE.search(text)
    return m.group(1) if m else None


EDIT_PROMPT = """Modify the following Python module to satisfy the request.
Return the COMPLETE updated module in one ```python code block and nothing else.

Request: {request}

```python
{source}
```"""

REPAIR_PROMPT = """A code change was rejected by a security verification gate.

Original module (trusted):
```python
{before}
```

Proposed module (rejected):
```python
{current}
```

Problems introduced by the change:
{problems}

Fix ONLY these problems while keeping the requested behaviour and the public API.
Return the COMPLETE fixed module in one ```python code block."""


def llm_edit(source: str, request: str) -> Optional[str]:
    return extract_code(chat(EDIT_PROMPT.format(request=request, source=source)))


class LLMRepair:
    name = "llm"

    def propose(self, before: str, current: str, report: GateReport) -> Optional[str]:
        problems = "\n".join(f"- line {f.line}: {f.cwe} {f.message} -> `{f.snippet.strip()[:120]}`"
                             for f in report.blocking)
        if report.tests is not None and not report.tests.ok:
            problems += "\n- functional tests failed: " + "; ".join(report.tests.errors[:3])
        try:
            return extract_code(chat(REPAIR_PROMPT.format(before=before, current=current, problems=problems)))
        except Exception:
            return None
