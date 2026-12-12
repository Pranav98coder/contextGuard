"""Optional local-LLM enrichment (Ollama). The platform is fully functional without it (deterministic fallback)."""
from __future__ import annotations

import json
import os
import urllib.request


def provider() -> str:
    return (os.environ.get("CG_LLM_PROVIDER") or "none").lower()


def deterministic_explanation(f: dict) -> str:
    flow = " → ".join(s["description"] for s in f.get("flow", [])[:5])
    parts = [f"**What:** {f['title']} ({f['cwe']}, {f['owasp']}) in `{f['location']}` ({f['symbol']}).",
             f"**Why it matters:** severity {f['severity']}, confidence {f['confidence_label']} ({f['confidence']}), "
             f"exploitability {f['exploitability_label']} - {f.get('reachability', {}).get('summary', 'n/a')}."]
    if flow:
        parts.append(f"**Data flow:** {flow}.")
    if f.get("validation", {}).get("reasons"):
        parts.append("**Validation:** " + "; ".join(f["validation"]["reasons"]) + ".")
    parts.append(f"**Status:** {f['status']} - {f['status_reason']}")
    parts.append(f"**Fix:** {f['remediation']}")
    return "\n\n".join(parts)


def explain(f: dict) -> dict:
    base = deterministic_explanation(f)
    if provider() != "ollama":
        return {"provider": "deterministic", "text": base}
    url = (os.environ.get("CG_OLLAMA_URL") or "http://localhost:11434").rstrip("/") + "/api/generate"
    prompt = ("You are an application security reviewer. In at most 120 words, explain to the developer why this finding matters "
              "and how to fix it. Do not invent facts beyond the evidence.\n\n" + base + "\n\nCode:\n" + f.get("snippet", ""))
    body = json.dumps({"model": (os.environ.get("CG_OLLAMA_MODEL") or "qwen2.5-coder:7b"), "prompt": prompt, "stream": False}).encode()
    try:
        req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=float((os.environ.get("CG_LLM_TIMEOUT") or "30"))) as resp:
            text = json.loads(resp.read()).get("response", "").strip()
        return {"provider": "ollama", "text": text or base, "evidence": base}
    except (OSError, ValueError) as exc:
        return {"provider": "deterministic", "text": base, "llm_error": str(exc)[:200]}
