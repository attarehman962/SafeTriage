"""Text views of an alert + evidence bundle, and the code-aware tokenizer.

Three views are produced:
  * full  - everything (rule, message, sink, slice, guards, constants, helpers, function)
  * focus - the data-flow essentials (sink + slice + guards + constants); used for char n-grams
  * line  - rule + message + sink line only (the "no context" ablation)
Comments are stripped by default so that `# this is safe` cannot steer the model.
"""
from __future__ import annotations

import re

from .context import Evidence, strip_line_comment
from .scanners.base import Finding

TOKEN_RE = re.compile(r"\[[A-Z]+\]|[A-Za-z_][A-Za-z0-9_]*|\d+|\*\*|==|!=|<=|>=|\+=|[^\s\w]")
CAMEL_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def split_identifier(token: str) -> list[str]:
    parts: list[str] = []
    for chunk in token.split("_"):
        if not chunk:
            continue
        parts.extend(p.lower() for p in CAMEL_RE.findall(chunk))
    return parts


def code_tokens(text: str) -> list[str]:
    out: list[str] = []
    for tok in TOKEN_RE.findall(text):
        if tok.startswith("[") and tok.endswith("]"):
            out.append(tok)
            continue
        low = tok.lower()
        out.append(low)
        if len(tok) > 2 and ("_" in tok or any(c.isupper() for c in tok[1:])):
            for p in split_identifier(tok):
                if p != low:
                    out.append(p)
    return out


def _clean(text: str, strip_comments: bool) -> str:
    if not strip_comments:
        return text.strip()
    return "\n".join(strip_line_comment(l) for l in text.splitlines()).strip()


def make_texts(f: Finding, ev: Evidence, strip_comments: bool = True) -> dict[str, str]:
    c = lambda s: _clean(s, strip_comments)  # noqa: E731
    head = f"[TOOL] {f.tool} [RULE] {f.rule_id.split(':')[0]} [CAT] {f.category or 'none'} [MSG] {f.message[:200]}"
    sink = f"[SINK] {c(ev.sink)}"
    trace = "[TRACE] " + " ; ".join(c(t) for _, t in ev.trace)
    guards = "[GUARD] " + " ; ".join(c(t) for _, t in ev.guards)
    consts = "[CONST] " + " ; ".join(c(t) for _, t in ev.constants)
    helpers = "[HELPER] " + " ; ".join(c(h).replace("\n", " ; ") for h in ev.helpers)
    func = "[FUNC] " + " ; ".join(c(l) for l in ev.function_lines if c(l))
    decor = "[DECOR] " + " ; ".join(ev.decorators)
    focus = " ".join([sink, trace, guards, consts])
    full = " ".join([head, focus, helpers, decor, func])
    line_only = " ".join([head, sink])
    return {"full": full, "focus": focus, "line": line_only}


def explanation_lines(ev: Evidence) -> list[tuple[int, str, str]]:
    """Candidate (line number, kind, text) units used for per-line explanations."""
    units: list[tuple[int, str, str]] = [(ev.sink_line, "sink", ev.sink)]
    seen = {ev.sink_line}
    for kind, items in (("guard", ev.guards), ("trace", ev.trace), ("constant", ev.constants)):
        for no, text in items:
            if no not in seen and text.strip():
                units.append((no, kind, text))
                seen.add(no)
    for i, text in enumerate(ev.function_lines):
        no = ev.function_start + i
        if no not in seen and text.strip() and not text.strip().startswith("#"):
            units.append((no, "context", text.strip()))
            seen.add(no)
    return units
