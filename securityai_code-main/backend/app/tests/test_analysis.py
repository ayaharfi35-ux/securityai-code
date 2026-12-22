import io
import json
import stat
import subprocess
import zipfile
from pathlib import Path

from alembic import command
from alembic.config import Config

from app.services.dependency_scanner import run_dependency_scan
from app.services.gitleaks_service import run_gitleaks_scan
from app.services.scanner_types import normalize_severity, redact_secrets
from app.services.semgrep_service import run_semgrep_scan
from app.tests.conftest import register_and_login


def _make_zip_bytes(files: dict[str, bytes], symlink_name: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
        if symlink_name:
            info = zipfile.ZipInfo(symlink_name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, b"/etc/passwd")
    return buf.getvalue()


def test_upload_validation_and_zip_slip_protection(client):
    headers = register_and_login(client, "sec@example.com")
    proj = client.post(
        "/api/v1/projects",
        json={"name": "Upload Test", "programming_language": "Python"},
        headers=headers,
    ).json()

    # Unsupported extension rejected
    bad_ext = client.post(
        "/api/v1/analyses/upload",
        data={"project_id": str(proj["id"])},
        files={"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")},
        headers=headers,
    )
    assert bad_ext.status_code == 400

    # ZIP Slip path traversal rejected
    traversal_zip = _make_zip_bytes({"../../evil.py": b"print('oops')"})
    bad_zip = client.post(
        "/api/v1/analyses/upload",
        data={"project_id": str(proj["id"])},
        files={"file": ("traversal.zip", traversal_zip, "application/zip")},
        headers=headers,
    )
    assert bad_zip.status_code == 400
    assert "traversal" in bad_zip.json()["detail"].lower()

    # Symlink inside ZIP rejected
    symlink_zip = _make_zip_bytes({"app.py": b"x = 1"}, symlink_name="link_to_etc")
    sym_res = client.post(
        "/api/v1/analyses/upload",
        data={"project_id": str(proj["id"])},
        files={"file": ("symlink.zip", symlink_zip, "application/zip")},
        headers=headers,
    )
    assert sym_res.status_code == 400
    assert "symbolic link" in sym_res.json()["detail"].lower()


def test_bandit_scan_normalization_and_ai_fallback(client):
    headers = register_and_login(client, "analyst@example.com")
    proj = client.post(
        "/api/v1/projects",
        json={"name": "Vuln Python App", "programming_language": "Python"},
        headers=headers,
    ).json()

    vulnerable_py = b"""
import subprocess
import hashlib

def run_cmd(user_input):
    return subprocess.run(f"echo {user_input}", shell=True)

def weak_hash(pw):
    return hashlib.md5(pw.encode()).hexdigest()
"""
    zip_bytes = _make_zip_bytes({"app/vuln.py": vulnerable_py})
    up_res = client.post(
        "/api/v1/analyses/upload",
        data={"project_id": str(proj["id"])},
        files={"file": ("vuln_app.zip", zip_bytes, "application/zip")},
        headers=headers,
    )
    assert up_res.status_code == 201
    analysis_id = up_res.json()["id"]

    start_res = client.post(
        f"/api/v1/analyses/{analysis_id}/start",
        json={"scanners": ["bandit"], "auto_explain": True},
        headers=headers,
    )
    assert start_res.status_code == 200

    detail = client.get(f"/api/v1/analyses/{analysis_id}", headers=headers).json()
    assert detail["status"] == "COMPLETED"
    assert detail["total_vulnerabilities"] >= 2

    vulns_res = client.get(f"/api/v1/analyses/{analysis_id}/vulnerabilities", headers=headers).json()
    assert vulns_res["total"] >= 2
    first_vuln = vulns_res["items"][0]
    assert first_vuln["scanner_name"] == "bandit"
    assert first_vuln["ai_suggestion"] is not None
    assert first_vuln["ai_suggestion"]["is_fallback"] is True
    assert "developer review" in first_vuln["ai_suggestion"]["disclaimer"].lower()

    # Dashboard reflects real findings
    dash = client.get("/api/v1/analyses/dashboard", headers=headers).json()
    assert dash["total_projects"] == 1
    assert dash["total_vulnerabilities"] >= 2
    assert dash["security_score"] < 100.0


def test_secret_redaction_and_normalization_helpers():
    assert normalize_severity("error") == "HIGH"
    assert normalize_severity("warning") == "MEDIUM"
    assert normalize_severity("critical") == "CRITICAL"

    raw = 'api_key = "sk-1234567890abcdef1234567890" and postgresql://admin:SuperSecret99@db.local:5432/prod'
    redacted = redact_secrets(raw)
    assert "sk-1234567890abcdef" not in redacted
    assert "SuperSecret99" not in redacted
    assert "[REDACTED]" in redacted or "[REDACTED_SECRET]" in redacted


def test_semgrep_gitleaks_osv_normalization_and_error_handling(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("cursor.execute(f'SELECT * FROM t WHERE id={x}')", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")

    monkeypatch.setattr("app.services.semgrep_service.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr("app.services.gitleaks_service.shutil.which", lambda _: "/usr/bin/gitleaks")
    monkeypatch.setattr("app.services.dependency_scanner.shutil.which", lambda _: "/usr/bin/osv-scanner")

    def fake_semgrep_run(*args, **kwargs):
        payload = {
            "results": [
                {
                    "check_id": "securecode-python-sql-injection",
                    "path": str(tmp_path / "app.py"),
                    "start": {"line": 1},
                    "extra": {
                        "message": "SQL injection risk",
                        "severity": "ERROR",
                        "lines": "cursor.execute(f'...')",
                        "metadata": {"cwe": "CWE-89", "vulnerability_type": "SQL Injection"},
                    },
                }
            ]
        }
        return subprocess.CompletedProcess(args[0], 1, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr("app.services.semgrep_service.subprocess.run", fake_semgrep_run)
    sem_res = run_semgrep_scan(tmp_path, docker_available=False)
    assert sem_res.status == "COMPLETED"
    assert len(sem_res.findings) == 1
    assert sem_res.findings[0].severity == "HIGH"
    assert sem_res.findings[0].cwe_id == "CWE-89"

    def fake_gitleaks_run(*args, **kwargs):
        payload = [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS Access Key detected",
                "File": str(tmp_path / "app.py"),
                "StartLine": 4,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
            }
        ]
        return subprocess.CompletedProcess(args[0], 1, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr("app.services.gitleaks_service.subprocess.run", fake_gitleaks_run)
    git_res = run_gitleaks_scan(tmp_path, docker_available=False)
    assert git_res.status == "COMPLETED"
    assert len(git_res.findings) == 1
    assert git_res.findings[0].severity == "CRITICAL"
    assert "AKIAIOSFODNN7EXAMPLE" not in git_res.findings[0].evidence

    def fake_osv_run(*args, **kwargs):
        payload = {
            "results": [
                {
                    "source": {"path": str(tmp_path / "requirements.txt")},
                    "packages": [
                        {
                            "package": {"name": "requests", "version": "2.19.0"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-x84v-xcm2-53pg",
                                    "summary": "Insufficiently Protected Credentials",
                                    "database_specific": {"severity": "HIGH"},
                                    "affected": [{"ranges": [{"events": [{"fixed": "2.31.0"}]}]}],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        return subprocess.CompletedProcess(args[0], 1, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr("app.services.dependency_scanner.subprocess.run", fake_osv_run)
    osv_res = run_dependency_scan(tmp_path, docker_available=False)
    assert osv_res.status == "COMPLETED"
    assert len(osv_res.findings) == 1
    assert "2.31.0" in osv_res.findings[0].recommendation


def test_alembic_upgrade_head(tmp_path, monkeypatch):
    backend_dir = Path(__file__).resolve().parents[2]
    db_path = tmp_path / "alembic_verify.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    from app.core.config import get_settings

    get_settings.cache_clear()
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    command.upgrade(cfg, "head")
    assert db_path.exists()
    get_settings.cache_clear()


def test_failed_scanner_does_not_report_completed(client):
    headers = register_and_login(client, "strict@example.com")
    proj = client.post(
        "/api/v1/projects",
        json={"name": "Strict Scanner Check", "programming_language": "Python"},
        headers=headers,
    ).json()

    up = client.post(
        "/api/v1/analyses/upload",
        data={"project_id": str(proj["id"])},
        files={"file": ("clean.py", b"def add(a, b):\n    return a + b\n", "text/plain")},
        headers=headers,
    ).json()

    bad = client.post(
        f"/api/v1/analyses/{up['id']}/start",
        json={"scanners": ["nonexistent"]},
        headers=headers,
    )
    assert bad.status_code == 400
