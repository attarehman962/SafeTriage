"""Mapping of scanner rule IDs / CWEs onto SafeTriage vulnerability categories.

The model is trained per category; alerts whose category cannot be determined are
reported as "unmodeled" and never suppressed.
"""
from __future__ import annotations

CATEGORIES: dict[str, tuple[str, int]] = {
    "sqli": ("SQL injection", 89),
    "cmdi": ("OS command injection", 78),
    "path_traversal": ("Path traversal", 22),
    "code_injection": ("Code injection (eval/exec)", 95),
    "deserialization": ("Unsafe deserialization", 502),
    "weak_hash": ("Weak hash used for security", 328),
    "weak_random": ("Insecure randomness", 330),
    "hardcoded_secret": ("Hard-coded secret", 798),
    "ssrf": ("Server-side request forgery", 918),
    "xss": ("Cross-site scripting", 79),
}

# Bandit test IDs -> category. Import-only checks (B403, B404, ...) are intentionally
# left out: they fire on `import pickle` lines and carry no triage signal.
BANDIT_MAP: dict[str, str] = {
    "B608": "sqli",
    "B602": "cmdi",
    "B604": "cmdi",
    "B605": "cmdi",
    "B307": "code_injection",
    "B102": "code_injection",
    "B301": "deserialization",
    "B302": "deserialization",
    "B506": "deserialization",
    "B303": "weak_hash",
    "B324": "weak_hash",
    "B311": "weak_random",
    "B105": "hardcoded_secret",
    "B106": "hardcoded_secret",
    "B107": "hardcoded_secret",
    "B310": "ssrf",
    "B308": "xss",
    "B703": "xss",
    "B704": "xss",
}

CWE_MAP: dict[int, str] = {
    89: "sqli",
    77: "cmdi",
    78: "cmdi",
    22: "path_traversal",
    23: "path_traversal",
    73: "path_traversal",
    94: "code_injection",
    95: "code_injection",
    502: "deserialization",
    327: "weak_hash",
    328: "weak_hash",
    916: "weak_hash",
    330: "weak_random",
    338: "weak_random",
    259: "hardcoded_secret",
    798: "hardcoded_secret",
    918: "ssrf",
    79: "xss",
    80: "xss",
}

# OWASP Benchmark category short names -> SafeTriage categories (tolerant mapping).
OWASP_MAP: dict[str, str] = {
    "sqli": "sqli",
    "cmdi": "cmdi",
    "pathtraver": "path_traversal",
    "xss": "xss",
    "hash": "weak_hash",
    "weakrand": "weak_random",
    "codeinj": "code_injection",
    "codeinjection": "code_injection",
    "deserialization": "deserialization",
    "deser": "deserialization",
    "ssrf": "ssrf",
    "hardcoded": "hardcoded_secret",
}


def category_cwe(category: str | None) -> int | None:
    if category and category in CATEGORIES:
        return CATEGORIES[category][1]
    return None


def category_label(category: str | None) -> str:
    if category and category in CATEGORIES:
        return CATEGORIES[category][0]
    return "Other"
