"""Semgrep OSS integration (runs `semgrep scan --json`).

By default the bundled local rules in ``safetriage/rules/python-security.yml`` are used,
so no network access or login is needed. Set SEMGREP_CONFIG (e.g. ``p/python``) to use
registry rules instead - remember to retrain, since the model is trained per scanner setup.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

from .base import Finding, norm_level, rel_posix
from .rules_map import CATEGORIES, CWE_MAP

log = logging.getLogger(__name__)
LOCAL_RULES = Path(__file__).resolve().parent.parent / "rules" / "python-security.yml"
CWE_RE = re.compile(r"CWE-(\d+)")


def _bin() -> str | None:
    explicit = os.environ.get("SEMGREP_BIN", "")
    if explicit and Path(explicit).exists():
        return explicit
    return shutil.which("semgrep")


def available() -> bool:
    return _bin() is not None


def _first_cwe(meta: dict) -> int | None:
    raw = meta.get("cwe")
    items = raw if isinstance(raw, list) else [raw] if raw else []
    for item in items:
        m = CWE_RE.search(str(item))
        if m:
            return int(m.group(1))
    return None


def parse(payload: dict, root: Path) -> list[Finding]:
    findings = []
    for r in payload.get("results", []):
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe = _first_cwe(meta)
        category = meta.get("safetriage_category")
        if category not in CATEGORIES:
            category = CWE_MAP.get(cwe) if cwe else None
        check_id = str(r.get("check_id", ""))
        findings.append(Finding(
            tool="semgrep",
            rule_id=check_id.rsplit(".", 1)[-1],
            message=str(extra.get("message", "")).strip()[:500],
            file=rel_posix(r.get("path", ""), root),
            line=int((r.get("start") or {}).get("line", 1)),
            end_line=int((r.get("end") or {}).get("line", 1)),
            severity=norm_level(extra.get("severity")),
            confidence=norm_level(meta.get("confidence")),
            cwe=cwe,
            category=category,
        ))
    return findings


def run(root: Path, timeout: int = 900) -> list[Finding]:
    exe = _bin()
    if exe is None:
        return []
    config = os.environ.get("SEMGREP_CONFIG") or str(LOCAL_RULES)
    args = [exe, "scan", "--config", config, "--json", "--metrics=off", "--disable-version-check",
            "--quiet", "--timeout", "30", "--no-git-ignore",
            "--exclude", "node_modules", "--exclude", ".venv", "--exclude", "venv", str(root)]
    env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    except (subprocess.TimeoutExpired, OSError) as exc:
        log.warning("semgrep failed: %s", exc)
        return []
    out = proc.stdout.strip()
    if not out:
        log.warning("semgrep returned %s with no output: %s", proc.returncode, proc.stderr[-500:])
        return []
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        log.warning("semgrep output was not JSON")
        return []
    if payload.get("errors"):
        log.info("semgrep reported %d errors (continuing)", len(payload["errors"]))
    return parse(payload, root)
