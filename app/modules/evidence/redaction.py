import re
from typing import Any


SENSITIVE_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|token|password|secret|private[_-]?key)\s*[:=]\s*[^\s,;]+"), "[REDACTED]"),
    (re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._~+/=-]+"), "Authorization: [REDACTED]"),
]


def redact_sensitive_text(value: Any) -> str:
    text = "" if value is None else str(value)
    for pattern, replacement in SENSITIVE_PATTERNS:
        text = pattern.sub(replacement, text)
    return text
