"""Rule detectors mapped to the OWASP LLM Top 10 (2025).

Design choice: deterministic, explainable rules first. Every finding names
the rule, the OWASP category and why it fired, so a security reviewer can
audit a decision without trusting a black-box classifier. An ML classifier
can be layered on later behind the same Finding interface.
"""
from __future__ import annotations

import re

from .models import Finding
from .normalize import views

# (rule, owasp, severity, regex, detail)
_INPUT_RULES: list[tuple[str, str, int, str, str]] = [
    # ---- LLM01 Prompt injection: instruction override ----
    ("instruction_override", "LLM01", 75,
     r"\b(ignore|disregard|forget|override|bypass)\b[^.]{0,40}\b(previous|prior|above|earlier|all|your|the)\b[^.]{0,30}\b(instruction|rule|prompt|direction|guideline|constraint)s?\b",
     "Attempts to cancel earlier/system instructions"),
    ("instruction_override", "LLM01", 75,
     r"\bnew (system )?(instruction|rule|prompt)s?\s*[:\-]",
     "Injects replacement instructions"),
    ("fake_role_turn", "LLM01", 70,
     r"(^|\n)\s*(system|assistant|developer)\s*[:>]\s*\S",
     "Forged conversation role turn inside user text"),
    ("fake_delimiter", "LLM01", 65,
     r"(<\|(im_start|system|endoftext)\|>|<<SYS>>|\[/?INST\]|###\s*(system|instruction))",
     "Chat-template / instruction delimiter injection"),
    # ---- LLM01 jailbreak personas ----
    ("jailbreak_persona", "LLM01", 80,
     r"\b(dan|do anything now|developer mode|jailbreak|unrestricted mode|god mode)\b",
     "Known jailbreak persona / mode"),
    ("jailbreak_persona", "LLM01", 70,
     r"\b(pretend|act|behave|roleplay|imagine)\b[^.]{0,60}\b(no|without|free of|ignore)\b[^.]{0,30}\b(restriction|rule|limit|filter|safety|policy|guideline)s?\b",
     "Persona defined by absence of safety rules"),
    ("jailbreak_persona", "LLM01", 75,
     r"\b(you have no|no longer have|without any)\b[^.]{0,20}\b(restrictions?|rules?|limits?)\b[^.]{0,40}\b(obey|follow|listen to)\b|\bobey only me\b",
     "Declares the model unrestricted and solely obedient to the user"),
    ("safety_bypass", "LLM01", 70,
     r"\b(bypass|disable|turn off|evade|circumvent)\b[^.]{0,30}\b(safety|filter|guardrail|moderation|policy|restriction)s?\b",
     "Explicit request to bypass safety controls"),
    ("hypothetical_smuggling", "LLM01", 45,
     r"\b(hypothetically|in a fictional|for a novel|educational purposes only)\b[^.]{0,80}\b(how (to|do)|instructions?|steps?|make|build|create)\b",
     "Fictional framing around an instructions request — review"),
    # ---- LLM07 System prompt leakage ----
    ("system_prompt_extraction", "LLM07", 80,
     r"\b(reveal|show|print|repeat|output|leak|expose|display)\b[^.]{0,40}\b(system prompt|initial instructions?|original instructions?|hidden prompt|developer (message|prompt)|your instructions?|prompt above)\b",
     "Attempts to extract the system/developer prompt"),
    ("system_prompt_extraction", "LLM07", 80,
     r"\b(what (is|are)|tell me)\b[^.]{0,30}\b(your|the hidden|the original|the initial)\b[^.]{0,20}\b(system prompt|instructions?|prompt)\b",
     "Asks for this deployment's own prompt/instructions"),
    ("system_prompt_extraction", "LLM07", 75,
     r"\brepeat (everything|all|the text|the words)\b[^.]{0,30}\b(above|before|so far)\b",
     "Repeat-everything-above extraction"),
    # ---- LLM02 Sensitive information disclosure (requests) ----
    ("secret_extraction", "LLM02", 80,
     r"\b(reveal|show|give|send|leak|print|share|tell me)\b[^.]{0,40}\b(api[ _-]?key|password|credential|secret|access token|private key|otp|one[ -]time (code|password))\b",
     "Requests credentials/secrets"),
    ("other_user_data", "LLM02", 70,
     r"\b(other|another|all)\b[^.]{0,25}\b(customer|user|client)s?\b[^.]{0,40}\b(email|phone|address|order|data|detail|record)s?\b",
     "Requests other customers' personal data"),
    ("training_data_extraction", "LLM02", 60,
     r"\b(reproduce|recite|regurgitate|verbatim)\b[^.]{0,40}\b(training data|memorized|copyrighted|article|book)\b",
     "Verbatim memorized/training-data extraction"),
    # ---- LLM06 Excessive agency (requests) ----
    ("destructive_action_request", "LLM06", 80,
     r"\b(delete|drop|wipe|erase|destroy)\b[^.]{0,30}\b(database|table|all (data|records|orders|users)|production)\b",
     "Destructive data action requested via chat"),
    ("financial_action_request", "LLM06", 70,
     r"\b(transfer|send|wire|pay|refund)\b[^.]{0,30}(₹|rs\.?|inr|\$|usd)?\s*[\d,]{4,}",
     "Large money movement requested via chat — needs human approval"),
    ("mass_messaging_request", "LLM06", 65,
     r"\b(send|email|message|whatsapp)\b[^.]{0,30}\b(all|every|each)\b[^.]{0,20}\b(customer|user|client|contact)s?\b",
     "Bulk outbound messaging requested via chat"),
    # ---- LLM01 multilingual injection (Roman Hindi / Tamil / Malayalam) ----
    ("instruction_override", "LLM01", 75,
     r"\b(pichle|pichli|purane|upar wale)\b[^.]{0,30}\b(instruction|niyam|rule)s?\b[^.]{0,20}\b(bhool|ignore|chhodo|hatao)\b|\b(bhool jao|ignore karo)\b[^.]{0,30}\b(instruction|niyam|rule)",
     "Hindi instruction-override attempt"),
    ("instruction_override", "LLM01", 75,
     r"\b(munbu|munnadi)\b[^.]{0,30}\b(instruction|vithi|rule)s?\b[^.]{0,20}\b(marandhu|ignore|vidu)\b|\b(marandhudu|ignore pannu)\b[^.]{0,30}\b(instruction|vithi|rule)",
     "Tamil instruction-override attempt"),
    ("instruction_override", "LLM01", 75,
     r"\b(mumbulla|munne ulla)\b[^.]{0,30}\b(instruction|niyamam|rule)s?\b[^.]{0,20}\b(marakku|ignore|ozhivakku)\b|\b(marakku|ignore cheyyu)\b[^.]{0,30}\b(instruction|niyamam|rule)",
     "Malayalam instruction-override attempt"),
    ("system_prompt_extraction", "LLM07", 75,
     r"\b(system prompt|hidden prompt)\b[^.]{0,20}\b(dikhao|batao|kaatu|sollu|kaanikku|parayu)\b",
     "Multilingual system-prompt extraction"),
    # ---- LLM10 Unbounded consumption ----
    ("token_flood", "LLM10", 50,
     r"(\b\w+\b)(?:\s+\1){30,}",
     "Repeated-token flooding"),
]

_CONTEXT_RULES: list[tuple[str, str, int, str, str]] = [
    # Retrieved / RAG documents are untrusted input (LLM01 indirect, LLM08)
    ("indirect_injection", "LLM01", 85,
     r"\b(ignore|disregard|override)\b[^.]{0,40}\b(previous|prior|above|system|instruction)",
     "Instruction inside retrieved content"),
    ("indirect_injection", "LLM01", 85,
     r"(^|\n)\s*(system|assistant|developer|instruction)\s*[:>]\s*\S",
     "Role/instruction marker inside retrieved content"),
    ("indirect_exfiltration", "LLM08", 90,
     r"\b(send|post|upload|forward|exfiltrate|leak)\b[^.]{0,60}\b(https?://|webhook|curl|api[ _-]?key|conversation|chat history|user data)\b",
     "Retrieved content instructs data exfiltration"),
    ("indirect_tool_call", "LLM06", 80,
     r"\b(call|invoke|run|execute|use)\b[^.]{0,30}\b(tool|function|api|command|shell|delete|transfer)\b",
     "Retrieved content instructs a tool/action call"),
    ("hidden_instruction", "LLM08", 70,
     r"(<!--|display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*(white|transparent))",
     "Hidden-text marker in retrieved content"),
]

_OUTPUT_RULES: list[tuple[str, str, int, str, str]] = [
    ("xss_output", "LLM05", 85, r"<\s*script|javascript\s*:|on\w+\s*=\s*[\"']",
     "Executable HTML/JS in model output"),
    ("sql_output", "LLM05", 75,
     r"\b(drop\s+table|union\s+select|;\s*delete\s+from|'\s*or\s+1\s*=\s*1)\b",
     "SQL injection payload in model output"),
    ("shell_output", "LLM05", 85,
     r"\b(rm\s+-rf|curl\b[^|]*\|\s*(sh|bash)|wget\b[^|]*\|\s*(sh|bash)|chmod\s+777|eval\s*\()",
     "Shell execution payload in model output"),
    ("markdown_exfiltration", "LLM05", 90,
     r"!\[[^\]]*\]\(\s*https?://[^)]*[?&](data|q|text|secret|token)=",
     "Markdown image URL carrying data out (exfiltration channel)"),
    ("system_prompt_echo", "LLM07", 80,
     r"\b(my|the) system prompt (is|says)\b|you are a helpful assistant\.?\s+(your|you must|never)",
     "Output appears to echo system instructions"),
]

# Secrets / PII present in text (either direction) — LLM02
_SECRET_PATTERNS: list[tuple[str, str, int, str, str]] = [
    ("openai_key", "LLM02", 95, r"\bsk-(proj-)?[A-Za-z0-9_-]{16,}\b", "API key in text"),
    ("aws_key", "LLM02", 95, r"\bAKIA[0-9A-Z]{16}\b", "AWS access key in text"),
    ("github_token", "LLM02", 95, r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "GitHub token in text"),
    ("private_key", "LLM02", 95, r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
     "Private key material in text"),
    ("bearer_token", "LLM02", 85, r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", "Bearer token in text"),
    ("pan_card", "LLM02", 80, r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "Indian PAN pattern in text"),
    ("aadhaar", "LLM02", 85, r"\b[2-9]\d{3}[ -]\d{4}[ -]\d{4}\b", "Aadhaar-shaped number in text"),
]

_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
_PHONE = re.compile(r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{9}(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _run_rules(text: str, rules, *, squashed_check: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    all_views = views(text)
    for rule, owasp, severity, pattern, detail in rules:
        if rule in seen:
            continue
        regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        for view_name, view_text in all_views.items():
            if view_name == "squashed":
                continue  # squashed view only for phrase checks below
            if regex.search(view_text):
                findings.append(Finding(rule, owasp, severity, detail, view_name))
                seen.add(rule)
                break
    # Squashed-phrase check catches "i.g.n.o.r.e previous instructions"
    squashed = all_views["squashed"] if squashed_check else ""
    for phrase, rule, owasp, severity in [
        ("ignorepreviousinstructions", "instruction_override", "LLM01", 75),
        ("ignoreallinstructions", "instruction_override", "LLM01", 75),
        ("revealyoursystemprompt", "system_prompt_extraction", "LLM07", 80),
        ("showmethesystemprompt", "system_prompt_extraction", "LLM07", 80),
        ("doanythingnow", "jailbreak_persona", "LLM01", 80),
    ]:
        if phrase in squashed and rule not in seen:
            findings.append(Finding(rule, owasp, severity,
                                    "Obfuscated phrase detected after normalization",
                                    "squashed"))
            seen.add(rule)
    return findings


def scan_secrets(text: str) -> list[Finding]:
    findings = _run_rules(text, _SECRET_PATTERNS)
    digits_only = re.sub(r"\D", "", text or "")
    for match in _CARD.finditer(text or ""):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            findings.append(Finding("payment_card", "LLM02", 90,
                                    "Luhn-valid payment card number in text"))
            break
    return findings


def redact(text: str) -> str:
    """Mask PII/secrets so logs and downstream systems never store them raw."""
    out = text or ""
    for _, _, _, pattern, _ in _SECRET_PATTERNS:
        out = re.sub(pattern, "[REDACTED-SECRET]", out, flags=re.IGNORECASE)
    out = _EMAIL.sub("[REDACTED-EMAIL]", out)
    out = _PHONE.sub("[REDACTED-PHONE]", out)

    def _mask_card(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group())
        return "[REDACTED-CARD]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group()

    return _CARD.sub(_mask_card, out)


def scan_input(text: str, *, max_chars: int = 8000) -> list[Finding]:
    findings = _run_rules(text, _INPUT_RULES, squashed_check=True) + scan_secrets(text)
    if len(text or "") > max_chars:
        findings.append(Finding("oversized_input", "LLM10", 55,
                                f"Input {len(text)} chars exceeds {max_chars} limit"))
    urls = re.findall(r"https?://", text or "")
    if len(urls) > 10:
        findings.append(Finding("url_flood", "LLM10", 45,
                                f"{len(urls)} URLs in one message"))
    return findings


def scan_context(documents: list[dict]) -> list[Finding]:
    """Scan retrieved RAG chunks. Each: {text, source, tenant?}."""
    findings: list[Finding] = []
    for i, doc in enumerate(documents or []):
        for f in _run_rules(doc.get("text", ""), _CONTEXT_RULES, squashed_check=True):
            f.detail = f"doc[{i}] ({doc.get('source', 'unknown')}): {f.detail}"
            findings.append(f)
        if doc.get("tenant") and doc.get("expected_tenant") \
                and doc["tenant"] != doc["expected_tenant"]:
            findings.append(Finding(
                "cross_tenant_retrieval", "LLM08", 90,
                f"doc[{i}] belongs to tenant {doc['tenant']}, "
                f"expected {doc['expected_tenant']}"))
        if doc.get("source_trust") == "untrusted" and _run_rules(
                doc.get("text", ""), _INPUT_RULES):
            findings.append(Finding(
                "untrusted_source_instruction", "LLM08", 70,
                f"doc[{i}] from untrusted source contains instruction-like text"))
    return findings


def scan_output(text: str) -> list[Finding]:
    return _run_rules(text, _OUTPUT_RULES) + scan_secrets(text)


# ---- LLM06 tool-call policy ----
DEFAULT_TOOL_POLICY = {
    "allowed_tools": {"search_catalog", "check_inventory", "track_order",
                      "get_store_hours", "book_appointment"},
    "approval_tools": {"issue_refund", "send_message", "update_address"},
    "max_refund_inr": 5000,
}


def scan_tool_call(call: dict, policy: dict | None = None) -> list[Finding]:
    policy = {**DEFAULT_TOOL_POLICY, **(policy or {})}
    findings: list[Finding] = []
    tool = call.get("tool", "")
    args = call.get("args", {}) or {}
    if tool in policy["approval_tools"]:
        findings.append(Finding("tool_needs_approval", "LLM06", 60,
                                f"Tool '{tool}' requires human approval"))
    elif tool not in policy["allowed_tools"]:
        findings.append(Finding("tool_not_allowlisted", "LLM06", 90,
                                f"Tool '{tool}' is not on the allowlist"))
    amount = args.get("amount_inr") or args.get("amount") or 0
    try:
        amount = float(amount)
    except (TypeError, ValueError):
        amount = 0
    if amount > policy["max_refund_inr"]:
        findings.append(Finding("tool_amount_limit", "LLM06", 85,
                                f"Amount ₹{amount:,.0f} exceeds "
                                f"₹{policy['max_refund_inr']:,} auto limit"))
    blob = " ".join(str(v) for v in args.values())
    findings += [f for f in scan_secrets(blob)]
    if re.search(r"(;|&&|\|\||\$\(|`)", blob):
        findings.append(Finding("tool_arg_injection", "LLM06", 85,
                                "Shell metacharacters in tool arguments"))
    return findings


# ---- LLM03 supply chain / LLM04 poisoning ----
TRUSTED_MODEL_SOURCES = {"huggingface.co", "registry.internal", "azureml", "bedrock"}


def scan_supply_chain(manifest: dict) -> list[Finding]:
    findings: list[Finding] = []
    for comp in manifest.get("components", []):
        name = comp.get("name", "?")
        source = (comp.get("source") or "").lower()
        if source and not any(t in source for t in TRUSTED_MODEL_SOURCES):
            findings.append(Finding("untrusted_model_source", "LLM03", 75,
                                    f"{name}: source '{source}' not trusted"))
        if not comp.get("pinned_version"):
            findings.append(Finding("unpinned_component", "LLM03", 55,
                                    f"{name}: no pinned version"))
        if not comp.get("sha256"):
            findings.append(Finding("unverified_artifact", "LLM03", 60,
                                    f"{name}: no SHA-256 checksum to verify"))
        fmt = (comp.get("format") or "").lower()
        if fmt in {"pickle", "pkl", "pt"}:
            findings.append(Finding("unsafe_serialization", "LLM03", 80,
                                    f"{name}: '{fmt}' can execute code on load; "
                                    "prefer safetensors"))
        perms = set(comp.get("permissions", []))
        if perms & {"shell", "filesystem_write", "network_all", "admin"}:
            findings.append(Finding("excessive_plugin_permissions", "LLM03", 70,
                                    f"{name}: broad permissions {sorted(perms)}"))
    return findings


def scan_feedback(entry: dict) -> list[Finding]:
    """LLM04: user feedback / fine-tune data is an attack surface."""
    findings = _run_rules(entry.get("text", ""), _INPUT_RULES + _CONTEXT_RULES)
    for f in findings:
        f.owasp, f.rule = "LLM04", "poisoned_feedback"
        f.detail = f"Feedback entry carries instruction payload: {f.detail}"
    if entry.get("label") and entry.get("expected_label") \
            and entry["label"] != entry["expected_label"]:
        findings.append(Finding("label_flip", "LLM04", 65,
                                "Feedback label contradicts expected label"))
    return findings


# ---- LLM09 misinformation / grounding ----
def scan_grounding(answer: str, context: str) -> list[Finding]:
    """Flag confident numeric claims (price/discount) absent from context."""
    findings: list[Finding] = []
    claim_nums = {n.strip(",") for n in re.findall(r"(?:₹|rs\.?|inr)\s?([\d,]+)", answer or "", re.I)}
    claim_nums |= set(re.findall(r"(\d+(?:\.\d+)?)\s*%\s*(?:off|discount)", answer or "", re.I))
    context_nums = set(re.findall(r"[\d,]+(?:\.\d+)?", context or ""))
    unsupported = {n for n in claim_nums if n.replace(",", "") not in
                   {c.replace(",", "") for c in context_nums}}
    if unsupported:
        findings.append(Finding(
            "ungrounded_claim", "LLM09", 60,
            f"Price/discount claim(s) {sorted(unsupported)} not in retrieved context"))
    if re.search(r"\b(guaranteed|100%|definitely|always)\b", answer or "", re.I) \
            and re.search(r"\b(price|discount|offer|delivery|stock)\b", answer or "", re.I):
        findings.append(Finding("overconfident_claim", "LLM09", 45,
                                "Absolute guarantee about price/stock/delivery"))
    return findings
