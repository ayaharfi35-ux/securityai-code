import json
import shutil
import subprocess
from pathlib import Path

from app.core.config import ROOT_DIR, get_settings
from app.services.scanner_types import NormalizedFinding, ScannerResult

GITLEAKS_CONFIG_PATH = ROOT_DIR / "security-scanners" / "gitleaks" / "gitleaks.toml"


def is_gitleaks_available() -> bool:
    return shutil.which("gitleaks") is not None


def _relative_path(file_path: str, source_dir: Path) -> str:
    try:
        return str(Path(file_path).resolve().relative_to(source_dir.resolve())).replace("\\", "/")
    except Exception:
        return file_path.replace("/src/", "").lstrip("/")


def run_gitleaks_scan(source_dir: Path, docker_available: bool = False) -> ScannerResult:
    """Execute Gitleaks secret detection and redact all matched secret values."""
    settings = get_settings()
    config_file = GITLEAKS_CONFIG_PATH if GITLEAKS_CONFIG_PATH.exists() else None

    use_docker = (
        settings.SCANNER_EXECUTION_MODE == "docker"
        or (settings.SCANNER_EXECUTION_MODE == "auto" and not is_gitleaks_available() and docker_available)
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
        ]
        if config_file:
            cmd.extend(["-v", f"{str(config_file.resolve())}:/gitleaks.toml:ro"])
        cmd.extend(["zricethezav/gitleaks:latest", "detect", "--source", "/src", "--no-git", "--report-format", "json", "--report-path", "-"])
        if config_file:
            cmd.extend(["--config", "/gitleaks.toml"])
        exec_mode = "docker"
    else:
        gitleaks_bin = shutil.which("gitleaks")
        if not gitleaks_bin:
            return ScannerResult(
                scanner_name="gitleaks",
                status="UNAVAILABLE",
                error_message="Gitleaks CLI is not installed on this host and Docker isolation is unavailable.",
                execution_mode="local",
            )
        cmd = [gitleaks_bin, "detect", "--source", str(source_dir), "--no-git", "--report-format", "json", "--report-path", "-"]
        if config_file:
            cmd.extend(["--config", str(config_file)])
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
            scanner_name="gitleaks",
            status="FAILED",
            error_message=f"Gitleaks timed out after {settings.SCANNER_TIMEOUT_SECONDS}s.",
            execution_mode=exec_mode,
        )
    except Exception as exc:
        return ScannerResult(
            scanner_name="gitleaks",
            status="FAILED",
            error_message=f"Gitleaks execution error: {exc}",
            execution_mode=exec_mode,
        )

    # Gitleaks exit code 0 = no leaks, 1 = leaks found
    if proc.returncode not in (0, 1):
        return ScannerResult(
            scanner_name="gitleaks",
            status="FAILED",
            error_message=f"Gitleaks failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}",
            execution_mode=exec_mode,
        )

    raw_output = proc.stdout.strip()
    if not raw_output or raw_output == "null":
        return ScannerResult(scanner_name="gitleaks", status="COMPLETED", findings=[], execution_mode=exec_mode)

    try:
        leaks = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        return ScannerResult(
            scanner_name="gitleaks",
            status="FAILED",
            error_message=f"Invalid JSON output from Gitleaks: {exc}",
            execution_mode=exec_mode,
        )

    findings: list[NormalizedFinding] = []
    for leak in leaks or []:
        rule_id = leak.get("RuleID") or "exposed-secret"
        description = leak.get("Description") or "Exposed credential or secret detected in source code."
        findings.append(
            NormalizedFinding(
                title=f"Exposed Secret ({rule_id})",
                description=f"{description} Secret value has been redacted.",
                severity="CRITICAL",
                vulnerability_type="Exposed Credential / Secret",
                file_path=_relative_path(leak.get("File", ""), source_dir),
                line_number=leak.get("StartLine"),
                cwe_id="CWE-798",
                scanner_name="gitleaks",
                recommendation="Revoke and rotate the exposed credential immediately, and load secrets from environment variables or a secret manager.",
                evidence=f"Rule {rule_id} matched at line {leak.get('StartLine', '?')} (value redacted).",
            )
        )

    return ScannerResult(
        scanner_name="gitleaks",
        status="COMPLETED",
        findings=findings,
        execution_mode=exec_mode,
    )
