import json
import shutil
import subprocess
from pathlib import Path

from app.core.config import ROOT_DIR, get_settings
from app.services.scanner_types import NormalizedFinding, ScannerResult, normalize_severity

SEMGREP_RULES_PATH = ROOT_DIR / "security-scanners" / "semgrep" / "rules.yml"


def is_semgrep_available() -> bool:
    return shutil.which("semgrep") is not None


def _relative_path(file_path: str, source_dir: Path) -> str:
    try:
        return str(Path(file_path).resolve().relative_to(source_dir.resolve())).replace("\\", "/")
    except Exception:
        return file_path.replace("/src/", "").lstrip("/")


def run_semgrep_scan(source_dir: Path, docker_available: bool = False) -> ScannerResult:
    """Execute Semgrep static analysis using local CLI or isolated Docker container."""
    settings = get_settings()
    rules_file = SEMGREP_RULES_PATH if SEMGREP_RULES_PATH.exists() else None

    use_docker = (
        settings.SCANNER_EXECUTION_MODE == "docker"
        or (settings.SCANNER_EXECUTION_MODE == "auto" and not is_semgrep_available() and docker_available)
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
        if rules_file:
            cmd.extend(["-v", f"{str(rules_file.resolve())}:/rules.yml:ro"])
            config_arg = "/rules.yml"
        else:
            config_arg = "auto"
        cmd.extend(["semgrep/semgrep", "semgrep", "--config", config_arg, "--json", "--quiet", "/src"])
        exec_mode = "docker"
    else:
        semgrep_bin = shutil.which("semgrep")
        if not semgrep_bin:
            return ScannerResult(
                scanner_name="semgrep",
                status="UNAVAILABLE",
                error_message="Semgrep CLI is not installed on this host and Docker isolation is unavailable.",
                execution_mode="local",
            )
        config_arg = str(rules_file) if rules_file else "auto"
        cmd = [semgrep_bin, "--config", config_arg, "--json", "--quiet", str(source_dir)]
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
            scanner_name="semgrep",
            status="FAILED",
            error_message=f"Semgrep timed out after {settings.SCANNER_TIMEOUT_SECONDS}s.",
            execution_mode=exec_mode,
        )
    except Exception as exc:
        return ScannerResult(
            scanner_name="semgrep",
            status="FAILED",
            error_message=f"Semgrep execution error: {exc}",
            execution_mode=exec_mode,
        )

    if proc.returncode not in (0, 1):
        return ScannerResult(
            scanner_name="semgrep",
            status="FAILED",
            error_message=f"Semgrep failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}",
            execution_mode=exec_mode,
        )

    raw_output = proc.stdout.strip()
    if not raw_output:
        return ScannerResult(scanner_name="semgrep", status="COMPLETED", findings=[], execution_mode=exec_mode)

    try:
        data = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        return ScannerResult(
            scanner_name="semgrep",
            status="FAILED",
            error_message=f"Invalid JSON output from Semgrep: {exc}",
            execution_mode=exec_mode,
        )

    findings: list[NormalizedFinding] = []
    for item in data.get("results", []):
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        cwe_raw = metadata.get("cwe")
        if isinstance(cwe_raw, list) and cwe_raw:
            cwe_id = str(cwe_raw[0]).split(":")[0].strip()
        elif isinstance(cwe_raw, str):
            cwe_id = cwe_raw.split(":")[0].strip()
        else:
            cwe_id = None

        check_id = item.get("check_id") or "semgrep.rule"
        findings.append(
            NormalizedFinding(
                title=check_id.split(".")[-1].replace("-", " ").title(),
                description=extra.get("message") or "Static analysis rule triggered.",
                severity=normalize_severity(extra.get("severity")),
                vulnerability_type=str(metadata.get("vulnerability_type") or metadata.get("category") or "SAST Finding"),
                file_path=_relative_path(item.get("path", ""), source_dir),
                line_number=(item.get("start") or {}).get("line"),
                cwe_id=cwe_id,
                scanner_name="semgrep",
                recommendation=extra.get("fix") or "Review and remediate according to secure coding guidelines.",
                evidence=extra.get("lines", ""),
            )
        )

    return ScannerResult(
        scanner_name="semgrep",
        status="COMPLETED",
        findings=findings,
        execution_mode=exec_mode,
    )
