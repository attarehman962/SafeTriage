"""Scan execution, serialisation and per-repository recalibration."""
from __future__ import annotations

import logging
import math
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from safetriage.conformal import Thresholds, compute_thresholds, min_calibration_size
from safetriage.config import get_settings
from safetriage.pipeline import Bundle, triage_path
from safetriage.scanners.rules_map import category_label

from .db import SessionLocal
from .models import Calibration, Feedback, Finding, Repo, Scan

log = logging.getLogger(__name__)


def _num(x: float | None) -> float | None:
    if x is None or (isinstance(x, float) and (math.isinf(x) or math.isnan(x))):
        return None
    return x


def new_workdir() -> Path:
    root = get_settings().work_dir
    root.mkdir(parents=True, exist_ok=True)
    d = root / uuid.uuid4().hex
    d.mkdir()
    return d


def get_or_create_repo(db: Session, name: str) -> Repo:
    name = (name or "default").strip()[:200] or "default"
    repo = db.scalar(select(Repo).where(Repo.name == name))
    if repo is None:
        repo = Repo(name=name)
        db.add(repo)
        db.flush()
    return repo


def latest_calibration(db: Session, repo_id: int, alpha: float, model_version: str) -> Calibration | None:
    return db.scalar(
        select(Calibration)
        .where(Calibration.repo_id == repo_id, Calibration.alpha == alpha, Calibration.model_version == model_version)
        .order_by(Calibration.created_at.desc())
        .limit(1)
    )


def _calibration_thresholds(cal: Calibration) -> Thresholds:
    return Thresholds(alpha=cal.alpha,
                      suppress=cal.lam_suppress if cal.lam_suppress is not None else float("inf"),
                      review=cal.lam_review if cal.lam_review is not None else float("inf"),
                      n_tp=cal.n_local_tp + (cal.n_global_tp if cal.mode == "combined" else 0),
                      source=f"repo:{cal.mode}")


def run_scan(scan_id: int, workdir: Path, bundle: Bundle) -> None:
    """Executed in a background task with its own DB session."""
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "running"
        db.commit()
        cal = latest_calibration(db, scan.repo_id, scan.alpha, bundle.version)
        th = _calibration_thresholds(cal) if cal else None
        result = triage_path(workdir, bundle, alpha=scan.alpha, thresholds=th, timeout=get_settings().scan_timeout_s)
        for tf in result.findings:
            f = tf.finding
            db.add(Finding(
                scan_id=scan.id, tool=f.tool, rule_id=f.rule_id[:200], category=f.category, cwe=f.cwe,
                severity=f.severity, confidence=f.confidence, message=f.message, file=f.file[:500], line=f.line,
                end_line=f.end_line, modeled=tf.modeled, score=tf.score, verdict=tf.verdict,
                explanation=tf.explanation, evidence=tf.evidence, texts=tf.texts,
            ))
        t = result.thresholds
        scan.status = "done"
        scan.model_version = result.model_version
        scan.threshold_source = t.source
        scan.lam_suppress = _num(t.suppress)
        scan.lam_review = _num(t.review)
        scan.n_calibration_tp = t.n_tp
        scan.scanners = result.scanners
        scan.n_files = result.n_files
        scan.duration_ms = result.duration_ms
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        log.exception("scan %s failed", scan_id)
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan is not None:
            scan.status = "failed"
            scan.error = str(exc)[:2000]
            scan.finished_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()
        shutil.rmtree(workdir, ignore_errors=True)


# ------------------------------------------------------------------ serialisation
def scan_summary(scan: Scan, counts: dict | None = None) -> dict:
    if counts is None:
        counts = {"total": 0, "keep": 0, "review": 0, "suppress": 0, "unmodeled": 0}
        for f in scan.findings:
            counts["total"] += 1
            counts[f.verdict] = counts.get(f.verdict, 0) + 1
            if not f.modeled:
                counts["unmodeled"] += 1
    return {
        "id": scan.id, "repo": scan.repo.name if scan.repo else None, "repo_id": scan.repo_id,
        "source": scan.source, "source_ref": scan.source_ref, "status": scan.status, "error": scan.error,
        "alpha": scan.alpha, "model_version": scan.model_version, "threshold_source": scan.threshold_source,
        "thresholds": {"suppress": scan.lam_suppress, "review": scan.lam_review, "n_tp": scan.n_calibration_tp},
        "scanners": scan.scanners or [], "n_files": scan.n_files, "duration_ms": scan.duration_ms,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "counts": counts,
    }


def finding_dict(f: Finding) -> dict:
    return {
        "id": f.id, "tool": f.tool, "rule_id": f.rule_id, "category": f.category,
        "category_label": category_label(f.category), "cwe": f.cwe, "severity": f.severity,
        "confidence": f.confidence, "message": f.message, "file": f.file, "line": f.line, "end_line": f.end_line,
        "modeled": f.modeled, "score": f.score, "verdict": f.verdict, "explanation": f.explanation or [],
        "evidence": f.evidence or {}, "feedback": ({"label": f.feedback.label, "note": f.feedback.note}
                                                   if f.feedback else None),
    }


# ------------------------------------------------------------------ recalibration
def recalibrate_repo(db: Session, repo: Repo, alpha: float, bundle: Bundle) -> dict:
    """Recompute thresholds for one repository from developer feedback.

    Feedback marked "tp" (real vulnerability) on modeled findings gives local calibration
    scores. If there are enough of them for this alpha the local set is used alone
    (exchangeable with future alerts of this repo); otherwise they are pooled with the
    global calibration set. Caveat: feedback is not a random sample of alerts, so the
    guarantee is only as good as that sampling - label a random batch where possible.
    """
    rows = db.execute(
        select(Finding, Feedback)
        .select_from(Finding)
        .join(Feedback, Feedback.finding_id == Finding.id)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(Scan.repo_id == repo.id, Finding.modeled.is_(True))
    ).all()
    tps = [f for f, fb in rows if fb.label == "tp"]
    fps = [f for f, fb in rows if fb.label == "fp"]

    def scores(items: list[Finding]) -> list[float]:
        if not items:
            return []
        # rescore with the current model so calibration matches the deployed scorer
        texts = [f.texts for f in items if f.texts]
        return [float(x) for x in bundle.model.score(texts)] if texts else []

    tp_s, fp_s = scores(tps), scores(fps)
    need = min_calibration_size(alpha)
    if len(tp_s) >= need:
        th = compute_thresholds(tp_s, alpha, source="repo:local", fp_scores=fp_s or None)
        mode = "local"
    else:
        th = compute_thresholds(bundle.calibration_tp_scores + tp_s, alpha, source="repo:combined",
                                fp_scores=bundle.calibration_fp_scores + fp_s)
        mode = "combined"
    cal = Calibration(repo_id=repo.id, alpha=alpha, lam_suppress=_num(th.suppress), lam_review=_num(th.review),
                      n_local_tp=len(tp_s), n_global_tp=len(bundle.calibration_tp_scores), mode=mode,
                      model_version=bundle.version)
    db.add(cal)

    # re-verdict every modeled finding of this repo's scans with the same alpha
    changed = 0
    scans = db.scalars(select(Scan).where(Scan.repo_id == repo.id, Scan.alpha == alpha, Scan.status == "done")).all()
    for scan in scans:
        for f in scan.findings:
            if not f.modeled or f.score is None:
                continue
            if scan.model_version != bundle.version and f.texts:
                f.score = float(bundle.model.score([f.texts])[0])
            v = th.verdict(f.score)
            if v != f.verdict:
                f.verdict = v
                changed += 1
        scan.lam_suppress, scan.lam_review = _num(th.suppress), _num(th.review)
        scan.threshold_source = th.source
        scan.n_calibration_tp = th.n_tp
    db.commit()
    return {"repo": repo.name, "alpha": alpha, "mode": mode, "local_real_vulnerabilities": len(tp_s),
            "local_false_positives": len(fp_s), "needed_for_local_only": need,
            "thresholds": th.to_json(), "findings_changed": changed}
