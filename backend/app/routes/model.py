"""Health and model-card endpoints."""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from safetriage import __version__
from safetriage.conformal import min_calibration_size
from safetriage.scanners import available_scanners
from safetriage.scanners.rules_map import CATEGORIES

from ..state import STATE

router = APIRouter(prefix="/api", tags=["model"])


@router.get("/health")
def health():
    return {"status": "ok", "version": __version__, "model_status": STATE.status, "model_error": STATE.error,
            "model_version": STATE.bundle.version if STATE.bundle else None,
            "scanners_available": available_scanners()}


@router.get("/model")
def model_card():
    bundle = STATE.require()
    card = dict(bundle.card)
    cal = dict(card.get("calibration", {}))
    # do not ship thousands of raw scores to the browser; the chart uses per-alpha summaries
    cal.pop("tp_scores", None)
    cal.pop("fp_scores", None)
    card["calibration"] = cal
    card["category_labels"] = {k: v[0] for k, v in CATEGORIES.items()}
    return card


class ThresholdQuery(BaseModel):
    alpha: float = Field(gt=0, lt=0.5)


@router.post("/model/thresholds")
def thresholds(q: ThresholdQuery):
    bundle = STATE.require()
    th = bundle.thresholds(q.alpha)
    return {**th.to_json(), "min_real_vulnerabilities_needed": min_calibration_size(q.alpha)}


@router.post("/model/retrain", status_code=202)
def retrain():
    STATE.retrain()
    return {"status": "training"}
