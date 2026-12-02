"""API tests (run inside the backend container: `make test`). Skipped if FastAPI is not installed."""
from __future__ import annotations

import io
import os
import zipfile

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    root = tmp_path_factory.mktemp("api")
    os.environ["DATABASE_URL"] = f"sqlite:///{root / 'test.db'}"
    os.environ["SKIP_BOOTSTRAP"] = "1"
    os.environ["WORK_DIR"] = str(root / "work")
    from fastapi.testclient import TestClient

    from safetriage.pipeline import load_bundle
    from safetriage.training import bootstrap

    bootstrap(root / "artifacts", root / "data", ["builtin"], per_template=4, seed=5)
    from app.main import app
    from app.state import STATE

    STATE.bundle = load_bundle(root / "artifacts")
    STATE.status = "ready"
    with TestClient(app) as c:
        yield c


def test_health_and_model(client):
    assert client.get("/api/health").json()["model_status"] == "ready"
    card = client.get("/api/model").json()
    assert "tp_scores" not in card["calibration"]
    th = client.post("/api/model/thresholds", json={"alpha": 0.05}).json()
    assert th["alpha"] == 0.05


def test_paste_scan_feedback_and_recalibrate(client):
    code = 'import os\nfrom flask import request\ndef f():\n    x = request.args.get("x")\n    os.system("ping " + x)\n'
    r = client.post("/api/scans", data={"source": "paste", "code": code, "alpha": "0.05", "repo_name": "t"})
    assert r.status_code == 202, r.text
    scan = client.get(f"/api/scans/{r.json()['id']}").json()
    assert scan["status"] == "done", scan
    assert scan["counts"]["total"] >= 1
    fid = scan["findings"][0]["id"]
    fb = client.post(f"/api/findings/{fid}/feedback", json={"label": "tp"}).json()
    assert fb["feedback"]["label"] == "tp"
    rec = client.post(f"/api/repos/{scan['repo_id']}/recalibrate", json={"alpha": 0.05}).json()
    assert rec["mode"] == "combined" and rec["local_real_vulnerabilities"] == 1
    sarif = client.get(f"/api/scans/{scan['id']}/sarif").json()
    assert sarif["version"] == "2.1.0"
    assert client.get("/api/scans").json()[0]["id"] == scan["id"]
    assert client.get("/api/repos").json()


def test_zip_upload_and_demo(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("pkg/a.py", "import hashlib\nh = hashlib.md5(b'x').hexdigest()\n")
    r = client.post("/api/scans", data={"source": "upload", "alpha": "0.02"},
                    files={"files": ("code.zip", buf.getvalue(), "application/zip")})
    assert r.status_code == 202, r.text
    assert client.get(f"/api/scans/{r.json()['id']}").json()["status"] == "done"
    r = client.post("/api/scans", data={"source": "demo"})
    demo = client.get(f"/api/scans/{r.json()['id']}").json()
    assert demo["counts"]["total"] >= 10 and demo["repo"] == "demo-app"


def test_bad_inputs(client):
    assert client.post("/api/scans", data={"source": "paste", "code": ""}).status_code == 400
    assert client.post("/api/scans", data={"source": "git", "git_url": "file:///etc"}).status_code == 400
    assert client.post("/api/scans", data={"source": "paste", "code": "x=1", "alpha": "0.9"}).status_code == 422
    assert client.get("/api/scans/999999").status_code == 404
