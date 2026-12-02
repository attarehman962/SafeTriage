"""Scan endpoints: create (paste / upload / git / demo), list, detail, SARIF, delete."""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from safetriage.config import get_settings
from safetriage.sarif import to_sarif
from safetriage.utils import UploadError, git_clone, safe_extract_zip, write_file

from ..db import get_db
from ..models import Finding, Scan
from ..services import finding_dict, get_or_create_repo, new_workdir, run_scan, scan_summary
from ..state import STATE

router = APIRouter(prefix="/api/scans", tags=["scans"])
DEMO_DIR = Path(__file__).resolve().parents[2] / "examples" / "demo_app"
ALLOWED_ALPHAS = (0.01, 0.02, 0.05, 0.10, 0.20)


def _check_alpha(alpha: float) -> float:
    if not 0.0 < alpha < 0.5:
        raise HTTPException(422, "alpha must be between 0 and 0.5")
    return round(alpha, 4)


async def _save_uploads(files: list[UploadFile], dest: Path) -> int:
    limit = get_settings().max_upload_mb * 1024 * 1024
    total = 0
    written = 0
    for up in files:
        name = up.filename or "upload.py"
        data = await up.read()
        total += len(data)
        if total > limit:
            raise UploadError(f"upload exceeds {get_settings().max_upload_mb} MB")
        if name.lower().endswith(".zip"):
            tmp = dest / f"__upload_{written}.zip"
            tmp.write_bytes(data)
            try:
                written += safe_extract_zip(tmp, dest / Path(name).stem)
            finally:
                tmp.unlink(missing_ok=True)
        elif name.endswith(".py"):
            write_file(dest, name, data)
            written += 1
    return written


@router.post("", status_code=202)
async def create_scan(
    background: BackgroundTasks,
    source: str = Form("paste"),
    repo_name: str = Form("default"),
    alpha: float = Form(0.05),
    code: Optional[str] = Form(None),
    filename: Optional[str] = Form(None),
    git_url: Optional[str] = Form(None),
    files: Optional[list[UploadFile]] = File(None),
    db: Session = Depends(get_db),
):
    bundle = STATE.require()
    alpha = _check_alpha(alpha)
    workdir = new_workdir()
    ref = None
    try:
        if source == "paste":
            if not code or not code.strip():
                raise UploadError("no code provided")
            if len(code.encode()) > 2 * 1024 * 1024:
                raise UploadError("pasted code is larger than 2 MB")
            name = filename if filename and filename.endswith(".py") else "snippet.py"
            write_file(workdir, name, code.encode())
            ref = name
        elif source == "upload":
            if not files:
                raise UploadError("no files uploaded")
            n = await _save_uploads(files, workdir)
            if n == 0:
                raise UploadError("no .py files found in the upload")
            ref = ", ".join((f.filename or "") for f in files)[:500]
        elif source == "git":
            if not git_url:
                raise UploadError("git_url is required")
            git_clone(git_url.strip(), workdir / "repo")
            ref = git_url.strip()
        elif source == "demo":
            shutil.copytree(DEMO_DIR, workdir / "demo_app")
            ref = "examples/demo_app"
            repo_name = repo_name if repo_name and repo_name != "default" else "demo-app"
        else:
            raise UploadError(f"unknown source {source!r}")
    except UploadError as exc:
        shutil.rmtree(workdir, ignore_errors=True)
        raise HTTPException(400, str(exc)) from exc

    repo = get_or_create_repo(db, repo_name)
    scan = Scan(repo_id=repo.id, source=source, source_ref=ref, status="queued", alpha=alpha)
    db.add(scan)
    db.commit()
    background.add_task(run_scan, scan.id, workdir, bundle)
    return {"id": scan.id, "status": scan.status}


@router.get("")
def list_scans(limit: int = 50, db: Session = Depends(get_db)):
    scans = db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(min(limit, 200))).all()
    ids = [s.id for s in scans]
    counts: dict[int, dict] = {i: {"total": 0, "keep": 0, "review": 0, "suppress": 0, "unmodeled": 0} for i in ids}
    if ids:
        rows = db.execute(select(Finding.scan_id, Finding.verdict, func.count())
                          .where(Finding.scan_id.in_(ids)).group_by(Finding.scan_id, Finding.verdict)).all()
        for sid, verdict, n in rows:
            counts[sid][verdict] = n
            counts[sid]["total"] += n
        rows = db.execute(select(Finding.scan_id, func.count())
                          .where(Finding.scan_id.in_(ids), Finding.modeled.is_(False)).group_by(Finding.scan_id)).all()
        for sid, n in rows:
            counts[sid]["unmodeled"] = n
    return [scan_summary(s, counts[s.id]) for s in scans]


def _get(db: Session, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id, options=[selectinload(Scan.findings).selectinload(Finding.feedback),
                                          selectinload(Scan.repo)])
    if scan is None:
        raise HTTPException(404, "scan not found")
    return scan


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = _get(db, scan_id)
    data = scan_summary(scan)
    data["findings"] = [finding_dict(f) for f in scan.findings]
    return data


@router.get("/{scan_id}/sarif")
def get_sarif(scan_id: int, db: Session = Depends(get_db)):
    scan = _get(db, scan_id)
    rows = [finding_dict(f) for f in scan.findings]
    th = {"alpha": scan.alpha, "suppress": scan.lam_suppress, "review": scan.lam_review, "source": scan.threshold_source}
    return JSONResponse(to_sarif(rows, th, scan.model_version or ""),
                        headers={"Content-Disposition": f'attachment; filename="safetriage-scan-{scan.id}.sarif"'})


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = _get(db, scan_id)
    db.delete(scan)
    db.commit()
