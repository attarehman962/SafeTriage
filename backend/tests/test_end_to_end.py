"""End-to-end: synthetic corpus -> train -> calibrate -> triage the demo app."""
from __future__ import annotations

from pathlib import Path

import pytest

from safetriage.pipeline import load_bundle, triage_path
from safetriage.training import bootstrap

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo_app"


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    root = tmp_path_factory.mktemp("st")
    card = bootstrap(root / "artifacts", root / "data", ["builtin"], per_template=4, seed=5)
    assert card is not None
    return load_bundle(root / "artifacts")


def test_model_card_contents(bundle):
    card = bundle.card
    assert card["scanners"] == ["builtin"]
    assert card["calibration"]["n_tp"] > 20
    m = card["metrics"]
    assert {r["alpha"] for r in m["per_alpha"]} == {0.01, 0.02, 0.05, 0.1}
    assert m["comment_robustness"]["max_abs_change"] == 0.0  # comments cannot move scores
    ids = {a["id"] for a in m["ablations"]}
    assert {"A0", "B1", "A3", "A5", "A6"} <= ids


def test_triage_demo_app(bundle):
    result = triage_path(DEMO, bundle, alpha=0.05)
    counts = result.counts()
    assert counts["total"] >= 10
    assert counts["keep"] + counts["review"] + counts["suppress"] == counts["total"]
    # thresholds are ordered and every modeled finding has a score
    th = result.thresholds
    assert th.review <= th.suppress
    assert all(f.score is not None for f in result.findings if f.modeled)
    d = result.to_dict()
    assert d["findings"][0]["evidence"]["function_lines"]
