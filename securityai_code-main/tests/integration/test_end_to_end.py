"""End-to-end integration test covering auth, project, upload, Bandit scan, AI fallback, and PDF report."""

import io
import sys
import zipfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.tests.conftest import register_and_login  # noqa: E402


def test_full_security_workflow(client):
    headers = register_and_login(client, "e2e@example.com", "SecureE2EPass123!")

    project = client.post(
        "/api/v1/projects",
        json={"name": "E2E Demo App", "description": "Integration check", "programming_language": "Python"},
        headers=headers,
    ).json()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("insecure.py", "import pickle\ndef load_data(raw):\n    return pickle.loads(raw)\n")

    upload = client.post(
        "/api/v1/analyses/upload",
        data={"project_id": str(project["id"])},
        files={"file": ("demo.zip", buf.getvalue(), "application/zip")},
        headers=headers,
    )
    assert upload.status_code == 201
    analysis_id = upload.json()["id"]

    start = client.post(
        f"/api/v1/analyses/{analysis_id}/start",
        json={"scanners": ["bandit"], "auto_explain": True},
        headers=headers,
    )
    assert start.status_code == 200

    status_res = client.get(f"/api/v1/analyses/{analysis_id}/status", headers=headers).json()
    assert status_res["status"] == "COMPLETED"
    assert status_res["total_vulnerabilities"] >= 1

    vulns = client.get(f"/api/v1/vulnerabilities?analysis_id={analysis_id}", headers=headers).json()
    vuln_id = vulns["items"][0]["id"]

    suggest = client.post(f"/api/v1/vulnerabilities/{vuln_id}/suggest-fix", headers=headers)
    assert suggest.status_code == 200
    assert len(suggest.json()["suggested_fix"]) > 10

    report = client.post(f"/api/v1/analyses/{analysis_id}/report", headers=headers)
    assert report.status_code == 201
    dl = client.get(f"/api/v1/reports/{report.json()['id']}/download", headers=headers)
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF-")
