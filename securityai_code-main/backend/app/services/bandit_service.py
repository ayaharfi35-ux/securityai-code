import json
import shutil
import subprocess
import sys
from pathlib import Path

from app.core.config import get_settings
from app.services.scanner_types import NormalizedFinding, ScannerResult, normalize_severity


def _relative_path(file_path: str, source_dir: Path) -> str:
    try:
        return str(Path(file_path).resolve().relative_to(source_dir.resolve())).replace("\\", "/")
    except Exception:
        return Path(file_path).name


def is_bandit_available() -> bool:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "bandit", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return proc.returncode == 0
    except Exception:
        return shutil.which("bandit") is not None


def run_bandit_scan(source_dir: Path, docker_available: bool = False) -> ScannerResult:
    """Execute Bandit Python AST static analysis inside isolated workspace or container."""
    settings = get_settings()
    py_files = list(source_dir.rglob("*.py"))
    if not py_files:
        return ScannerResult(
            scanner_name="bandit",
            status="COMPLETED",
            findings=[],
            error_message=None,
            execution_mode="local",
        )

    use_docker = (
        settings.SCANNER_EXECUTION_MODE == "docker"
        or (settings.SCANNER_EXECUTION_MODE == "auto" and docker_available)
    )

    if use_docker and docker_available:
        cmd = [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--network=none",
            "--user",
            "1000:1000",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--cpus",
            settings.SCANNER_DOCKER_CPUS,
            "--memory",
            settings.SCANNER_DOCKER_MEMORY,
            "-v",
            f"{str(source_dir.resolve())}:/src:ro",
            "python:3.11-slim",
            "bandit",
            "-r",
            "/src",
            "-f",
            "json",
            "-q",
        ]
        exec_mode = "docker"
    else:
        if not is_bandit_available():
            return ScannerResult(
                scanner_name="bandit",
                status="UNAVAILABLE",
                error_message="Bandit is not installed in the backend Python environment.",
                execution_mode="local",
            )
        cmd = [sys.executable, "-m", "bandit", "-r", str(source_dir), "-f", "json", "-q"]
        exec_mode = "local"

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(source_dir),
            capture_output=True,
            text=True,
            timeout=settings.SCANNER_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return ScannerResult(
            scanner_name="bandit",
            status="FAILED",
            error_message=f"Bandit timed out after {settings.SCANNER_TIMEOUT_SECONDS}s.",
            execution_mode=exec_mode,
        )
    except Exception as exc:
        return ScannerResult(
            scanner_name="bandit",
            status="FAILED",
            error_message=f"Bandit execution error: {exc}",
            execution_mode=exec_mode,
        )

    # Bandit returns 0 (no issues) or 1 (issues found). Any other code is an error.
    if proc.returncode not in (0, 1):
        return ScannerResult(
            scanner_name="bandit",
            status="FAILED",
            error_message=f"Bandit failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}",
            execution_mode=exec_mode,
        )

    raw_output = proc.stdout.strip()
    if not raw_output:
        return ScannerResult(scanner_name="bandit", status="COMPLETED", findings=[], execution_mode=exec_mode)

    try:
        data = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        return ScannerResult(
            scanner_name="bandit",
            status="FAILED",
            error_message=f"Invalid JSON output from Bandit: {exc}",
            execution_mode=exec_mode,
        )

    findings: list[NormalizedFinding] = []
    for item in data.get("results", []):
        issue_cwe = item.get("issue_cwe") or {}
        cwe_num = issue_cwe.get("id")
        cwe_id = f"CWE-{cwe_num}" if cwe_num else None
        sev = normalize_severity(item.get("issue_severity"))
        if sev == "HIGH" and (item.get("issue_confidence") or "").upper() == "HIGH" and item.get("test_id") in {"B102", "B307", "B602", "B608"}:
            sev = "CRITICAL"
        test_name = item.get("test_name") or item.get("test_id") or "Bandit Finding"
        findings.append(
            NormalizedFinding(
                title=f"[{item.get('test_id', 'BANDIT')}] {test_name.replace('_', ' ').title()}",
                description=item.get("issue_text", "Security weakness detected by Bandit."),
                severity=sev,
                vulnerability_type=test_name.replace("_", " ").title(),
                file_path=_relative_path(item.get("filename", ""), source_dir),
                line_number=item.get("line_number"),
                cwe_id=cwe_id,
                scanner_name="bandit",
                recommendation=item.get("more_info") or "Refactor the flagged Python pattern using secure standard library APIs.",
                evidence=item.get("code", ""),
            )
        )

    return ScannerResult(
        scanner_name="bandit",
        status="COMPLETED",
        findings=findings,
        execution_mode=exec_mode,
    )
