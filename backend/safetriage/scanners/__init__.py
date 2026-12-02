"""Scanner registry."""
from __future__ import annotations

import logging
from pathlib import Path

from . import bandit_scanner, builtin_scanner, semgrep_scanner
from .base import Finding

log = logging.getLogger(__name__)

REGISTRY = {
    "bandit": bandit_scanner,
    "semgrep": semgrep_scanner,
    "builtin": builtin_scanner,
}


def available_scanners(requested: list[str] | None = None) -> list[str]:
    names = requested or list(REGISTRY)
    return [n for n in names if n in REGISTRY and REGISTRY[n].available()]


def run_scanners(root: Path, names: list[str], timeout: int = 900) -> list[Finding]:
    findings: list[Finding] = []
    for name in names:
        module = REGISTRY.get(name)
        if module is None or not module.available():
            log.info("scanner %s not available, skipped", name)
            continue
        if name == "builtin":
            results = module.run(root)
        else:
            results = module.run(root, timeout=timeout)
        log.info("scanner %s: %d findings", name, len(results))
        findings.extend(results)
    return findings


__all__ = ["Finding", "REGISTRY", "available_scanners", "run_scanners"]
