"""Unit tests for the SafeTriage core (no web framework / database needed)."""
from __future__ import annotations

import ast
import io
import json
import zipfile
from pathlib import Path

import numpy as np
import pytest

from safetriage import datagen
from safetriage.conformal import compute_thresholds, crc_threshold, evaluate, min_calibration_size, tighten
from safetriage.context import build_evidence, strip_line_comment
from safetriage.features import code_tokens, make_texts
from safetriage.sarif import to_sarif
from safetriage.scanners import bandit_scanner, builtin_scanner, semgrep_scanner
from safetriage.scanners.base import Finding
from safetriage.utils import UploadError, safe_extract_zip, safe_relpath

# ----------------------------------------------------------------- conformal


def test_crc_infinite_when_too_few_calibration_points():
    assert np.isinf(crc_threshold([0.1, 0.2], alpha=0.05))
    assert min_calibration_size(0.05) == 19


def test_crc_bound_holds_on_average():
    rng = np.random.default_rng(0)
    alpha = 0.1
    realised = []
    for _ in range(400):
        tp = rng.beta(2, 5, size=300)  # scores of real vulnerabilities
        cal, test = tp[:150], tp[150:]
        lam = crc_threshold(cal, alpha)
        realised.append(np.mean(test >= lam))
    assert np.mean(realised) <= alpha + 0.01


def test_tighten_never_lowers_threshold():
    lam = 0.4
    assert tighten(lam, [0.1, 0.3]) == lam  # no FP above -> unchanged
    t = tighten(lam, [0.5, 0.9])
    assert lam <= t <= 0.5


def test_thresholds_verdicts():
    th = compute_thresholds(np.linspace(0, 0.5, 100), alpha=0.05)
    assert th.review <= th.suppress
    assert th.verdict(0.99) == "suppress"
    assert th.verdict(0.0) == "keep"
    assert th.verdict(None) == "keep"
    assert th.verdict(0.99, modeled=False) == "keep"


def test_evaluate():
    m = evaluate([0.9, 0.1, 0.8, 0.2], [True, False, True, False], 0.5)
    assert m["fp_removed"] == 1.0 and m["tp_suppressed"] == 0.0


# ----------------------------------------------------------------- context / features

SRC = '''
import os
from flask import Flask, request, abort
app = Flask(__name__)
ALLOWED_FILES = {"a.txt", "b.txt"}
BASE = "/srv"

def _clean(x):
    return os.path.basename(x)

@app.route("/f")
def read_file():
    name = request.args.get("f", "")
    if name not in ALLOWED_FILES:
        abort(400)
    path = os.path.join(BASE, name)
    with open(path) as fh:  # safe
        return fh.read()
'''


def test_evidence_slice_guards_and_constants():
    line = next(i for i, l in enumerate(SRC.splitlines(), 1) if "open(path)" in l)
    ev = build_evidence(SRC, line)
    assert ev.function_name == "read_file"
    trace_text = " ".join(t for _, t in ev.trace)
    assert "os.path.join(BASE, name)" in trace_text
    assert "request.args.get" in trace_text
    assert any("not in ALLOWED_FILES" in g for _, g in ev.guards)
    assert any("ALLOWED_FILES" in c for _, c in ev.constants)
    assert ev.decorators and "app.route" in ev.decorators[0]


def test_evidence_handles_syntax_errors():
    ev = build_evidence("def broken(:\n    pass\n", 1)
    assert not ev.parse_ok and ev.function_lines


def test_strip_comment_respects_strings():
    assert strip_line_comment('x = "a # b"  # comment') == 'x = "a # b"'
    assert strip_line_comment("# only") == ""


def test_texts_ignore_comments():
    f = Finding("builtin", "ST-PATH", "msg", "a.py", 1, 1, category="path_traversal")
    a = make_texts(f, build_evidence("open(p)  # safe", 1))
    b = make_texts(f, build_evidence("open(p)", 1))
    assert a == b


def test_code_tokens_split_identifiers():
    toks = code_tokens("ALLOWED_FILES userInput")
    assert "allowed" in toks and "files" in toks and "input" in toks


# ----------------------------------------------------------------- scanners


def test_builtin_scanner_flags_both_sanitised_and_raw():
    hits = builtin_scanner.scan_source(SRC)
    assert any(r == "ST-PATH" for r, _, _ in hits)
    safe_yaml = "import yaml\nyaml.load(s, Loader=yaml.SafeLoader)\n"
    assert not builtin_scanner.scan_source(safe_yaml)
    assert builtin_scanner.scan_source("import yaml\nyaml.load(s)\n")


def test_bandit_parser():
    payload = {"results": [{
        "filename": "/repo/app.py", "line_number": 7, "line_range": [7, 8], "test_id": "B608",
        "test_name": "hardcoded_sql_expressions", "issue_severity": "MEDIUM", "issue_confidence": "LOW",
        "issue_cwe": {"id": 89, "link": "x"}, "issue_text": "Possible SQL injection",
    }]}
    (f,) = bandit_scanner.parse(payload, Path("/repo"))
    assert f.category == "sqli" and f.file == "app.py" and f.end_line == 8 and f.confidence == "LOW"


def test_semgrep_parser():
    payload = {"results": [{
        "check_id": "tmp.rules.safetriage-eval-dynamic", "path": "/repo/x.py",
        "start": {"line": 3, "col": 1}, "end": {"line": 3, "col": 9},
        "extra": {"message": "eval", "severity": "ERROR",
                  "metadata": {"cwe": ["CWE-95: Eval Injection"], "safetriage_category": "code_injection"}},
    }]}
    (f,) = semgrep_scanner.parse(payload, Path("/repo"))
    assert f.category == "code_injection" and f.rule_id == "safetriage-eval-dynamic" and f.severity == "HIGH"
    assert f.cwe == 95


# ----------------------------------------------------------------- datagen


def test_datagen_files_parse(tmp_path):
    cases = datagen.generate(tmp_path, per_template=1, seed=3)
    assert len(cases) == len(datagen.TEMPLATES) * len(datagen.FRAMEWORKS)
    for c in cases:
        ast.parse((tmp_path / c.path).read_text())
    gt = datagen.load_ground_truth(tmp_path / "expectedresults.csv")
    assert len(gt) == len(cases)
    assert {v["vulnerable"] for v in gt.values()} == {True, False}


# ----------------------------------------------------------------- uploads


def test_safe_relpath():
    assert safe_relpath("../etc/passwd") is None
    assert safe_relpath("/abs/x.py") == "abs/x.py"
    assert safe_relpath("pkg/mod.py") == "pkg/mod.py"


def test_zip_slip_is_blocked(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ok/a.py", "x = 1\n")
        zf.writestr("../evil.py", "x = 2\n")
        zf.writestr("readme.md", "ignored")
    zp = tmp_path / "u.zip"
    zp.write_bytes(buf.getvalue())
    out = tmp_path / "out"
    out.mkdir()
    n = safe_extract_zip(zp, out)
    assert n == 1 and (out / "ok" / "a.py").exists()
    assert not (tmp_path / "evil.py").exists()


def test_zip_bomb_limit(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.py", "0" * 2_000_000)
    zp = tmp_path / "b.zip"
    zp.write_bytes(buf.getvalue())
    with pytest.raises(UploadError):
        safe_extract_zip(zp, tmp_path, max_total_bytes=1_000_000)


# ----------------------------------------------------------------- sarif


def test_sarif_marks_suppressions():
    rows = [
        {"tool": "builtin", "rule_id": "ST-SQLI", "message": "m", "file": "a.py", "line": 3, "end_line": 3,
         "severity": "HIGH", "verdict": "suppress", "score": 0.9, "modeled": True, "category": "sqli", "cwe": 89},
        {"tool": "builtin", "rule_id": "ST-SQLI", "message": "m", "file": "a.py", "line": 9, "end_line": 9,
         "severity": "HIGH", "verdict": "keep", "score": 0.1, "modeled": True, "category": "sqli", "cwe": 89},
    ]
    doc = to_sarif(rows, {"alpha": 0.05})
    res = doc["runs"][0]["results"]
    assert "suppressions" in res[0] and "suppressions" not in res[1]
    json.dumps(doc)
