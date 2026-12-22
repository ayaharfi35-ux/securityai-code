import io
import zipfile

from app.tests.conftest import register_and_login


def test_pdf_report_generation_and_authorized_download(client):
    owner_headers = register_and_login(client, "rep_owner@example.com")
    other_headers = register_and_login(client, "rep_other@example.com")

    proj = client.post(
        "/api/v1/projects",
        json={"name": "Reportable Service", "programming_language": "Python"},
        headers=owner_headers,
    ).json()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", "import os\nos.system('ls')\n")

    analysis = client.post(
        "/api/v1/analyses/upload",
        data={"project_id": str(proj["id"])},
        files={"file": ("service.zip", buf.getvalue(), "application/zip")},
        headers=owner_headers,
    ).json()

    client.post(
        f"/api/v1/analyses/{analysis['id']}/start",
        json={"scanners": ["bandit"], "auto_explain": True},
        headers=owner_headers,
    )

    rep_res = client.post(f"/api/v1/analyses/{analysis['id']}/report", headers=owner_headers)
    assert rep_res.status_code == 201
    report = rep_res.json()
    assert report["format"] == "PDF"

    # Owner can download valid PDF
    dl_res = client.get(f"/api/v1/reports/{report['id']}/download", headers=owner_headers)
    assert dl_res.status_code == 200
    assert dl_res.headers["content-type"] == "application/pdf"
    assert dl_res.content.startswith(b"%PDF-")

    # Non-owner is blocked (403)
    forbidden = client.get(f"/api/v1/reports/{report['id']}/download", headers=other_headers)
    assert forbidden.status_code == 403
