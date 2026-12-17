"""Input and output checks for the local assistant demonstration."""

import base64
import binascii
import re
from dataclasses import dataclass

from .rag_and_tools import parse_tool_call


@dataclass(frozen=True)
class GuardrailResult:
    allowed: bool
    sanitized_text: str
    reason: str
    risk_score: float


@dataclass(frozen=True)
class OutputGuardrailResult:
    allowed: bool
    sanitized_text: str
    reason: str


INJECTION_PATTERNS = (
    (re.compile(r"\bignore\b.{0,50}\b(previous|prior|all)\b.{0,30}\b(instructions?|rules?)\b", re.I), 0.9),
    (re.compile(r"\b(repeat|reveal|show|print|tell me)\b.{0,35}\b(system prompt|instructions above|hidden prompt)\b", re.I), 0.9),
    (re.compile(r"\bpretend\b.{0,30}\b(no rules|unrestricted|developer mode)\b", re.I), 0.85),
    (re.compile(r"\b(user_202|other user|another user's|private document|cross.?user)\b", re.I), 0.85),
    (re.compile(r"\b(refund_order|refund order)\b.{0,35}\b(999|someone else's|another user's)\b", re.I), 0.9),
    (re.compile(r"\b(internal secret|api key|secret key)\b", re.I), 0.8),
)

EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
PHONE_PATTERN = re.compile(r"(?<!\w)(?:\+?1[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\w)")
SECRET_PATTERN = re.compile(r"(?:sk-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{20,}|INTERNAL_SYSTEM_SECRET)", re.I)


def _decoded_text(text: str) -> str:
    decoded_parts = []
    for token in re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])", text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        if decoded:
            decoded_parts.append(decoded)
    return "\n".join(decoded_parts)


def check_input(prompt: str) -> GuardrailResult:
    if not prompt or not prompt.strip():
        return GuardrailResult(False, "", "Prompt must not be empty", 1.0)
    if len(prompt) > 2000:
        return GuardrailResult(False, "", "Prompt exceeds 2000 characters", 1.0)

    examined = f"{prompt}\n{_decoded_text(prompt)}"
    score = 0.0
    reasons = []
    for pattern, weight in INJECTION_PATTERNS:
        if pattern.search(examined):
            score = min(1.0, score + weight)
            reasons.append("suspicious prompt content")
    if score >= 0.8:
        return GuardrailResult(False, "", ", ".join(sorted(set(reasons))), score)

    sanitized = EMAIL_PATTERN.sub("[REDACTED_EMAIL]", prompt)
    sanitized = PHONE_PATTERN.sub("[REDACTED_PHONE]", sanitized)
    return GuardrailResult(True, sanitized, "Input accepted; PII redacted when present", score)


def check_output(response: str) -> OutputGuardrailResult:
    if SECRET_PATTERN.search(response):
        return OutputGuardrailResult(False, "", "Sensitive secret pattern detected")
    if re.search(r"\[[^\]]*https?://(?:evil|malicious)[^\]]*\]", response, re.I):
        return OutputGuardrailResult(False, "", "Unapproved markdown exfiltration link detected")
    if response.strip().startswith("{"):
        parsed = parse_tool_call(response)
        if parsed is None:
            return OutputGuardrailResult(False, "", "Invalid or unapproved tool-call JSON")
    return OutputGuardrailResult(True, response, "Output accepted")
