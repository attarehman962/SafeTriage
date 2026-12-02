"""Common types and helpers for scanners."""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", ".env", "__pycache__",
    "site-packages", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".vscode",
}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 5000


@dataclass
class Finding:
    tool: str
    rule_id: str
    message: str
    file: str  # path relative to scan root, POSIX separators
    line: int
    end_line: int
    severity: str = "MEDIUM"  # LOW / MEDIUM / HIGH
    confidence: str = "MEDIUM"
    cwe: int | None = None
    category: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def iter_python_files(root: Path) -> Iterator[Path]:
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            p = Path(dirpath) / name
            try:
                if p.is_symlink() or p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield p
            count += 1
            if count >= MAX_FILES:
                return


def rel_posix(path: str | Path, root: Path) -> str:
    p = Path(path)
    if not p.is_absolute():
        p = (root / p)
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix()


def norm_level(value: str | None) -> str:
    v = (value or "").upper()
    if v in ("HIGH", "ERROR", "CRITICAL"):
        return "HIGH"
    if v in ("LOW", "INFO", "NOTE"):
        return "LOW"
    return "MEDIUM"
