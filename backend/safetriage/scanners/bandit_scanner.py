"""Bandit integration (runs `bandit -f json`)."""
from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sys
from pathlib import Path

from .base import Finding, norm_level, rel_posix
from .rules_map import BANDIT_MAP, CWE_MAP

log = logging.getLogger(__name__)
EXCLUDES = ".git,node_modules,venv,.venv,__pycache__,site-packages,build,dist"


def _cmd() -> list[str] | None:
    exe = shutil.which("bandit")
    if exe:
        return [exe]
    try:
        import bandit  # noqa: F401
        return [sys.executable, "-m", "bandit"]
    except ImportError:
        return None


def available() -> bool:
    return _cmd() is not None


def parse(payload: dict, root: Path) -> list[Finding]:
    findings = []
    for r in payload.get("results", []):
        test_id = str(r.get("test_id", ""))
        cwe = None
        cwe_obj = r.get("issue_cwe")
        if isinstance(cwe_obj, dict) and cwe_obj.get("id"):
            try:
                cwe = int(cwe_obj["id"])
            except (TypeError, ValueError):
                cwe = None
        category = BANDIT_MAP.get(test_id) or (CWE_MAP.get(cwe) if cwe else None)
        line = int(r.get("line_number") or 1)
        rng = r.get("line_range") or [line]
        findings.append(Finding(
            tool="bandit",
            rule_id=f"{test_id}:{r.get('test_name', '')}".rstrip(":"),
            message=str(r.get("issue_text", "")),
            file=rel_posix(r.get("filename", ""), root),
            line=line,
            end_line=int(max(rng)) if rng else line,
            severity=norm_level(r.get("issue_severity")),
            confidence=norm_level(r.get("issue_confidence")),
            cwe=cwe,
            category=category,
        ))
    return findings


def run(root: Path, timeout: int = 900) -> list[Finding]:
    cmd = _cmd()
    if cmd is None:
        return []
    args = cmd + ["-r", str(root), "-f", "json", "-q", "-x", EXCLUDES]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        log.warning("bandit failed: %s", exc)
        return []
    # Bandit exits 1 when issues are found; that is not an error.
    out = proc.stdout.strip()
    if not out:
        if proc.returncode not in (0, 1):
            log.warning("bandit returned %s: %s", proc.returncode, proc.stderr[-500:])
        return []
    try:
        payload = json.loads(out[out.find("{"):])
    except json.JSONDecodeError:
        log.warning("bandit output was not JSON")
        return []
    return parse(payload, root)
