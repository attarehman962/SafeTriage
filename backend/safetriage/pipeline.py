"""Inference: scan a directory, build evidence, score, and apply the calibrated thresholds."""
from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from .conformal import Thresholds, compute_thresholds
from .context import build_evidence
from .features import make_texts
from .model import load_model
from .scanners import available_scanners, run_scanners
from .scanners.base import Finding
from .scanners.rules_map import category_label

log = logging.getLogger(__name__)


@dataclass
class Bundle:
    model: object
    card: dict

    @property
    def version(self) -> str:
        return self.card.get("model_version", "unknown")

    @property
    def calibration_tp_scores(self) -> list[float]:
        return self.card.get("calibration", {}).get("tp_scores", [])

    @property
    def calibration_fp_scores(self) -> list[float]:
        return self.card.get("calibration", {}).get("fp_scores", [])

    @property
    def categories(self) -> set[str]:
        return set(self.card.get("categories", []))

    @property
    def scanners(self) -> list[str]:
        return self.card.get("scanners", [])

    def thresholds(self, alpha: float, extra_tp_scores: list[float] | None = None, local_only: bool = False,
                   source: str = "global") -> Thresholds:
        scores = list(extra_tp_scores or []) if local_only else self.calibration_tp_scores + list(extra_tp_scores or [])
        fps = None if local_only else self.calibration_fp_scores
        return compute_thresholds(scores, alpha, source=source, fp_scores=fps)


def load_bundle(artifacts_dir: Path) -> Bundle:
    model = load_model(artifacts_dir)
    card_name = "transformer_card.json" if getattr(model, "backend", "") == "transformer" else "model_card.json"
    card = json.loads((artifacts_dir / card_name).read_text())
    return Bundle(model=model, card=card)


@dataclass
class TriagedFinding:
    finding: Finding
    modeled: bool
    score: float | None
    verdict: str
    explanation: list[dict] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    texts: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = self.finding.to_dict()
        d.update({
            "category_label": category_label(self.finding.category),
            "modeled": self.modeled, "score": self.score, "verdict": self.verdict,
            "explanation": self.explanation, "evidence": self.evidence,
        })
        return d


@dataclass
class TriageResult:
    findings: list[TriagedFinding]
    thresholds: Thresholds
    scanners: list[str]
    n_files: int
    duration_ms: int
    model_version: str

    def counts(self) -> dict:
        c = {"total": len(self.findings), "suppress": 0, "review": 0, "keep": 0, "unmodeled": 0}
        for t in self.findings:
            c[t.verdict] += 1
            if not t.modeled:
                c["unmodeled"] += 1
        return c

    def to_dict(self) -> dict:
        return {"counts": self.counts(), "thresholds": self.thresholds.to_json(), "scanners": self.scanners,
                "n_files": self.n_files, "duration_ms": self.duration_ms, "model_version": self.model_version,
                "findings": [f.to_dict() for f in self.findings]}


def _count_py(root: Path) -> int:
    from .scanners.base import iter_python_files
    return sum(1 for _ in iter_python_files(root))


def triage_path(root: Path, bundle: Bundle, alpha: float, thresholds: Thresholds | None = None,
                scanners: list[str] | None = None, timeout: int = 900) -> TriageResult:
    t0 = time.time()
    root = root.resolve()
    use = available_scanners(scanners or bundle.scanners or None)
    if bundle.scanners and set(use) != set(bundle.scanners):
        log.warning("scanners differ from training (%s vs %s): calibration may not transfer", use, bundle.scanners)
    th = thresholds or bundle.thresholds(alpha)
    findings = run_scanners(root, use, timeout=timeout)

    sources: dict[str, str] = {}
    rows: list[TriagedFinding] = []
    for f in findings:
        if f.file not in sources:
            try:
                sources[f.file] = (root / f.file).read_text(encoding="utf-8", errors="replace")
            except OSError:
                sources[f.file] = ""
        ev = build_evidence(sources[f.file], f.line)
        texts = make_texts(f, ev)
        modeled = f.category in bundle.categories
        rows.append(TriagedFinding(finding=f, modeled=modeled, score=None, verdict="keep",
                                   evidence=ev.to_dict(), texts=texts))
        rows[-1]._ev = ev  # type: ignore[attr-defined]

    modeled_rows = [r for r in rows if r.modeled]
    if modeled_rows:
        scores = bundle.model.score([r.texts for r in modeled_rows])
        for r, s in zip(modeled_rows, scores):
            r.score = round(float(s), 6)
            r.verdict = th.verdict(r.score)
            r.explanation = bundle.model.explain(r._ev)  # type: ignore[attr-defined]
    order = {"keep": 0, "review": 1, "suppress": 2}
    rows.sort(key=lambda r: (order[r.verdict], r.score if r.score is not None else -1.0, r.finding.file, r.finding.line))
    return TriageResult(findings=rows, thresholds=th, scanners=use, n_files=_count_py(root),
                        duration_ms=int((time.time() - t0) * 1000), model_version=bundle.version)


def default_artifacts() -> Path:
    return Path(os.environ.get("ARTIFACTS_DIR", "./artifacts"))
