"""Conformal risk control (Angelopoulos et al., ICLR 2024) for alert suppression.

Loss for a *real* vulnerability i at threshold lam:  L_i(lam) = 1[score_i >= lam]
(i.e. it would be suppressed). L is non-increasing in lam and bounded by B = 1.
Given n calibration scores of real vulnerabilities, choose

    lam_hat = inf { lam : n/(n+1) * R_n(lam) + B/(n+1) <= alpha }

Then, if calibration and test real vulnerabilities are exchangeable,
E[ fraction of real vulnerabilities suppressed ] <= alpha.
If n is too small (B/(n+1) > alpha) nothing can be suppressed safely -> lam_hat = +inf.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass

import numpy as np

INF = float("inf")


def crc_threshold(tp_scores, alpha: float, bound: float = 1.0) -> float:
    s = np.sort(np.asarray(tp_scores, dtype=float))
    n = s.size
    if n == 0 or not (0.0 < alpha < 1.0) or bound / (n + 1) > alpha:
        return INF
    candidates = np.unique(s)
    # fraction of TP scores >= candidate (non-increasing in candidate)
    ge = (n - np.searchsorted(s, candidates, side="left")) / n
    ok = (n / (n + 1)) * ge + bound / (n + 1) <= alpha
    if ok.any():
        return float(candidates[np.argmax(ok)])
    return float(np.nextafter(s[-1], INF))  # suppress only scores above every calibration TP


def min_calibration_size(alpha: float) -> int:
    """Smallest number of calibration real-vulnerabilities for which suppression is possible."""
    return max(1, math.ceil(1.0 / alpha - 1.0))


@dataclass
class Thresholds:
    alpha: float
    suppress: float  # score >= suppress -> suppress
    review: float    # review <= score < suppress -> review
    n_tp: int
    source: str = "global"

    def verdict(self, score: float | None, modeled: bool = True) -> str:
        if not modeled or score is None:
            return "keep"
        if score >= self.suppress:
            return "suppress"
        if score >= self.review:
            return "review"
        return "keep"

    def to_json(self) -> dict:
        d = asdict(self)
        d["suppress"] = None if math.isinf(self.suppress) else self.suppress
        d["review"] = None if math.isinf(self.review) else self.review
        return d


def review_alpha(alpha: float) -> float:
    return min(0.5, 5.0 * alpha)


def tighten(lam: float, fp_scores) -> float:
    """Raise lam as far as possible without losing any calibration false positive.

    Any lam' >= lam_hat has pointwise lower loss, so E[loss(lam')] <= E[loss(lam_hat)] <= alpha:
    the guarantee is preserved. We move to the midpoint between lam_hat and the lowest
    calibration-FP score at or above it, so real vulnerabilities just above lam_hat are kept.
    """
    if fp_scores is None or math.isinf(lam):
        return lam
    fp = np.asarray(fp_scores, dtype=float)
    above = fp[fp >= lam]
    if above.size == 0:
        return lam
    return float((lam + above.min()) / 2.0)


def compute_thresholds(tp_scores, alpha: float, source: str = "global", fp_scores=None) -> Thresholds:
    lam = tighten(crc_threshold(tp_scores, alpha), fp_scores)
    lam_review = tighten(crc_threshold(tp_scores, review_alpha(alpha)), fp_scores)
    lam_review = min(lam_review, lam)
    return Thresholds(alpha=alpha, suppress=lam, review=lam_review, n_tp=int(len(tp_scores)), source=source)


def evaluate(scores, is_fp, lam: float) -> dict:
    scores = np.asarray(scores, dtype=float)
    is_fp = np.asarray(is_fp, dtype=bool)
    sup = scores >= lam
    n_fp, n_tp = int(is_fp.sum()), int((~is_fp).sum())
    return {
        "fp_removed": float(sup[is_fp].mean()) if n_fp else 0.0,
        "tp_suppressed": float(sup[~is_fp].mean()) if n_tp else 0.0,
        "suppressed_share": float(sup.mean()) if scores.size else 0.0,
        "n_fp": n_fp,
        "n_tp": n_tp,
    }
