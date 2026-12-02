"""Safe handling of untrusted uploads: zip extraction and git cloning."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

GIT_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~/-]+?(\.git)?/?$")
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._/-]")


class UploadError(ValueError):
    pass


def safe_relpath(name: str) -> str | None:
    """Normalise an uploaded file name; return None if it escapes the target dir."""
    name = name.replace("\\", "/").lstrip("/")
    p = PurePosixPath(name)
    if not name or any(part in ("..", "") for part in p.parts) or p.is_absolute():
        return None
    cleaned = SAFE_NAME_RE.sub("_", str(p))
    return cleaned or None


def write_file(dest_root: Path, name: str, data: bytes) -> Path:
    rel = safe_relpath(name)
    if rel is None:
        raise UploadError(f"unsafe file name: {name!r}")
    target = (dest_root / rel).resolve()
    if not str(target).startswith(str(dest_root.resolve()) + os.sep):
        raise UploadError(f"unsafe file name: {name!r}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return target


def safe_extract_zip(zip_path: Path, dest_root: Path, max_total_bytes: int = 200 * 1024 * 1024,
                     max_members: int = 20000, only_python: bool = True) -> int:
    """Extract a zip without zip-slip, symlinks or zip bombs. Returns number of files written."""
    written = 0
    total = 0
    with zipfile.ZipFile(zip_path) as zf:
        members = zf.infolist()
        if len(members) > max_members:
            raise UploadError("archive has too many entries")
        for info in members:
            if info.is_dir():
                continue
            # reject symlinks (unix mode in the high bits of external_attr)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            if only_python and not info.filename.endswith(".py"):
                continue
            total += info.file_size
            if total > max_total_bytes:
                raise UploadError("archive is too large when extracted")
            rel = safe_relpath(info.filename)
            if rel is None:
                continue
            with zf.open(info) as src:
                data = src.read(info.file_size + 1)
            if len(data) > info.file_size:
                raise UploadError("archive member size mismatch")
            write_file(dest_root, rel, data)
            written += 1
    return written


def git_clone(url: str, dest: Path, timeout: int = 180) -> None:
    if not GIT_URL_RE.match(url):
        raise UploadError("only public https:// git URLs are supported")
    if shutil.which("git") is None:
        raise UploadError("git is not installed in this container")
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="echo")
    cmd = ["git", "-c", "protocol.file.allow=never", "-c", "core.symlinks=false", "clone", "--depth", "1",
           "--single-branch", "--no-tags", "--", url, str(dest)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, check=False)
    except subprocess.TimeoutExpired as exc:
        raise UploadError("git clone timed out") from exc
    if proc.returncode != 0:
        raise UploadError(f"git clone failed: {proc.stderr.strip()[-300:]}")
