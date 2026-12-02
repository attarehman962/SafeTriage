"""Repositories and per-repository recalibration."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Calibration, Feedback, Finding, Repo, Scan
from ..services import recalibrate_repo
from ..state import STATE

router = APIRouter(prefix="/api/repos", tags=["repos"])


class RecalibrateIn(BaseModel):
    alpha: float = Field(default=0.05, gt=0, lt=0.5)


@router.get("")
def list_repos(db: Session = Depends(get_db)):
    repos = db.scalars(select(Repo).order_by(Repo.name)).all()
    out = []
    for r in repos:
        n_scans = db.scalar(select(func.count()).select_from(Scan).where(Scan.repo_id == r.id)) or 0
        n_fb = db.scalar(select(func.count()).select_from(Feedback)
                         .join(Finding, Finding.id == Feedback.finding_id)
                         .join(Scan, Scan.id == Finding.scan_id)
                         .where(Scan.repo_id == r.id)) or 0
        cals = db.scalars(select(Calibration).where(Calibration.repo_id == r.id)
                          .order_by(Calibration.created_at.desc()).limit(5)).all()
        out.append({"id": r.id, "name": r.name, "scans": n_scans, "feedback": n_fb,
                    "calibrations": [{"alpha": c.alpha, "mode": c.mode, "lam_suppress": c.lam_suppress,
                                      "n_local_tp": c.n_local_tp, "model_version": c.model_version,
                                      "created_at": c.created_at.isoformat()} for c in cals]})
    return out


@router.post("/{repo_id}/recalibrate")
def recalibrate(repo_id: int, body: RecalibrateIn, db: Session = Depends(get_db)):
    repo = db.get(Repo, repo_id)
    if repo is None:
        raise HTTPException(404, "repo not found")
    bundle = STATE.require()
    return recalibrate_repo(db, repo, round(body.alpha, 4), bundle)
