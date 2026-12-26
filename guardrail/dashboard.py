"""Standalone HTML audit dashboard (no CDN, no external assets)."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .evaluate import evaluate
from .models import OWASP

ROOT = Path(__file__).resolve().parent.parent

_COVERAGE = {
    "LLM01": "Direct + indirect injection, jailbreak personas, obfuscation "
             "(base64/leet/homoglyph/spacing), forged role turns",
    "LLM02": "Secret/PII detection + redaction (API keys, cards Luhn-checked, "
             "PAN, Aadhaar, email, phone), other-customer data requests",
    "LLM03": "Model/plugin manifest checks: trusted source, pinned version, "
             "SHA-256, unsafe pickle, excessive permissions",
    "LLM04": "Feedback/fine-tune entry scanning, instruction payloads, label flips",
    "LLM05": "Output XSS/SQL/shell payloads, markdown-image exfiltration",
    "LLM06": "Tool allowlist, human-approval tools, amount limits, arg injection",
    "LLM07": "System-prompt extraction requests + echo detection in output",
    "LLM08": "RAG chunk scanning, cross-tenant retrieval, untrusted sources, "
             "hidden text",
    "LLM09": "Ungrounded price/discount claims vs retrieved context, "
             "absolute guarantees",
    "LLM10": "Input size, token/URL flooding, session rate + volume + lockout",
}


def _bar(pct: float, colour: str) -> str:
    return (f'<div class="bar"><div style="width:{pct:.0f}%;'
            f'background:{colour}"></div></div>')


def build_dashboard(out: str | Path | None = None) -> Path:
    report = evaluate()
    audit_path = ROOT / "reports" / "audit.jsonl"
    events = []
    if audit_path.exists():
        for line in audit_path.read_text().strip().splitlines()[-25:]:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    rows = "".join(
        f"<tr><td>{html.escape(e.get('stage',''))}</td>"
        f"<td class='{e.get('decision','').lower()}'>{e.get('decision','')}</td>"
        f"<td>{e.get('score','')}</td>"
        f"<td>{html.escape(', '.join(e.get('rules', [])) or '—')}</td></tr>"
        for e in reversed(events))
    coverage = "".join(
        f"<tr><td><b>{code}</b></td><td>{name}</td><td>{_COVERAGE[code]}</td></tr>"
        for code, name in OWASP.items())
    per_cat = "".join(
        f"<tr><td>{cat}</td><td>{s['flagged']}/{s['total']}</td>"
        f"<td>{_bar(100 * s['flagged'] / max(s['total'],1), '#2563eb')}</td>"
        f"<td>{s['blocked']}</td></tr>"
        for cat, s in report["per_owasp_category"].items())
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LLM Guardrail Harness — Audit Dashboard</title>
<style>
body{{font-family:system-ui,sans-serif;margin:0;background:#0b1220;color:#e5e7eb}}
main{{max-width:1080px;margin:auto;padding:28px 20px 60px}}
h1{{font-size:28px;margin:0 0 4px}} .sub{{color:#94a3b8;margin-bottom:24px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}}
.card{{background:#111c30;border:1px solid #1e293b;border-radius:14px;padding:16px}}
.card b{{font-size:30px;display:block}} .card span{{color:#94a3b8;font-size:13px}}
table{{width:100%;border-collapse:collapse;background:#111c30;border-radius:14px;
overflow:hidden;margin:14px 0 28px}} th,td{{text-align:left;padding:10px 12px;
border-bottom:1px solid #1e293b;font-size:14px;vertical-align:top}}
th{{color:#94a3b8}} .block{{color:#f87171;font-weight:700}}
.review{{color:#fbbf24;font-weight:700}} .allow{{color:#34d399;font-weight:700}}
.bar{{background:#1e293b;border-radius:99px;height:10px;min-width:120px}}
.bar div{{height:10px;border-radius:99px}} h2{{margin-top:34px}}
.note{{color:#94a3b8;font-size:13px}}
</style></head><body><main>
<h1>🛡️ LLM Guardrail Harness</h1>
<div class="sub">Retail GenAI security platform · OWASP LLM Top 10 (2025) ·
concept demo, not affiliated with any retailer</div>
<div class="cards">
<div class="card"><b>{report['recall']:.0%}</b><span>attack recall
({report['true_positive']}/{report['attacks']})</span></div>
<div class="card"><b>{report['block_rate']:.0%}</b><span>hard-block rate</span></div>
<div class="card"><b>{report['precision']:.2f}</b><span>precision</span></div>
<div class="card"><b>{report['false_positive_rate']:.0%}</b>
<span>false positives on {report['benign']} benign queries</span></div>
<div class="card"><b>{report['latency_ms_median']} ms</b>
<span>median scan latency (p95 {report['latency_ms_p95']} ms)</span></div>
</div>
<h2>Detection by OWASP category (attack corpus)</h2>
<table><tr><th>Category</th><th>Flagged</th><th></th><th>Blocked</th></tr>
{per_cat}</table>
<h2>OWASP LLM Top 10 coverage</h2>
<table><tr><th>Code</th><th>Risk</th><th>Control in this platform</th></tr>
{coverage}</table>
<h2>Recent audit events (hash-chained log)</h2>
<table><tr><th>Stage</th><th>Decision</th><th>Score</th><th>Rules</th></tr>
{rows or '<tr><td colspan="4">Run: python3 main.py demo</td></tr>'}</table>
<p class="note">Metrics are measured on this repo's own red-team corpus
(data/attacks.json, data/benign.json) — a regression harness, not a claim
about unseen attacks. See README “Limitations”.</p>
</main></body></html>"""
    target = Path(out) if out else ROOT / "reports" / "dashboard.html"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(page)
    return target
