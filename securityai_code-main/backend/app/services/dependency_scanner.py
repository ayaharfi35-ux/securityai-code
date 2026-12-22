import json
import shutil
import subprocess
from pathlib import Path

from app.core.config import get_settings
from app.services.scanner_types import NormalizedFinding, ScannerResult, normalize_severity

DEPENDENCY_MANIFESTS = {
    "requirements.txt",
    "package.json",
    "package-lock.json",
    "pyproject.toml",
    "pom.xml",
}


def is_osv_available() -> bool:
    return shutil.which("osv-scanner") is not None


def _has_dependency_manifests(source_dir: Path) -> bool:
    return any(p.name.lower() in DEPENDENCY_MANIFESTS for p in source_dir.rglob("*") if p.is_file())


def _relative_path(file_path: str, source_dir: Path) -> str:
    try:
        return str(Path(file_path).resolve().relative_to(source_dir.resolve())).replace("\\", "/")
    except Exception:
        return file_path.replace("/src/", "").lstrip("/")


def _extract_fixed_version(vuln: dict) -> str:
    for affected in vuln.get("affected", []):
        for r in affected.get("ranges", []):
            for event in r.get("events", []):
                if "fixed" in event:
                    return str(event["fixed"])
    return "latest patched release"


def _extract_severity(vuln: dict) -> str:
    db_specific = vuln.get("database_specific") or {}
    if db_specific.get("severity"):
        return normalize_severity(str(db_specific["severity"]))
    for sev_entry in vuln.get("severity", []):
        score = str(sev_entry.get("score", ""))
        if score.startswith("CVSS:"):
            return "HIGH"
    return "HIGH"


def run_dependency_scan(source_dir: Path, docker_available: bool = False) -> ScannerResult:
    """Execute OSV-Scanner against dependency manifests and lockfiles."""
    settings = get_settings()
    if not _has_dependency_manifests(source_dir):
        return ScannerResult(
            scanner_name="osv",
            status="COMPLETED",
            findings=[],
            error_message=None,
            execution_mode="local",
        )

    use_docker = (
        settings.SCANNER_EXECUTION_MODE == "docker"
        or (settings.SCANNER_EXECUTION_MODE == "auto" and not is_osv_available() and docker_available)
    )

    if use_docker and docker_available:
        cmd = [
            "docker",
            "run",
            "--rm",
            "--read-only",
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
            "ghcr.io/google/osv-scanner:latest",
            "scan",
            "--format",
            "json",
            "-r",
            "/src",
        ]
        exec_mode = "docker"
    else:
        osv_bin = shutil.which("osv-scanner")
        if not osv_bin:
            return ScannerResult(
                scanner_name="osv",
                status="UNAVAILABLE",
                error_message="OSV-Scanner CLI is not installed on this host and Docker isolation is unavailable.",
                execution_mode="local",
            )
        cmd = [osv_bin, "scan", "--format", "json", "-r", str(source_dir)]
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
            scanner_name="osv",
            status="FAILED",
            error_message=f"OSV-Scanner timed out after {settings.SCANNER_TIMEOUT_SECONDS}s.",
            execution_mode=exec_mode,
        )
    except Exception as exc:
        return ScannerResult(
            scanner_name="osv",
            status="FAILED",
            error_message=f"OSV-Scanner execution error: {exc}",
            execution_mode=exec_mode,
        )

    # OSV-Scanner returns 0 (clean), 1 (vulns found), 128 (no packages found)
    if proc.returncode not in (0, 1, 128):
        return ScannerResult(
            scanner_name="osv",
            status="FAILED",
            error_message=f"OSV-Scanner failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}",
            execution_mode=exec_mode,
        )

    raw_output = proc.stdout.strip()
    if not raw_output:
        return ScannerResult(scanner_name="osv", status="COMPLETED", findings=[], execution_mode=exec_mode)

    try:
        data = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        return ScannerResult(
            scanner_name="osv",
            status="FAILED",
            error_message=f"Invalid JSON output from OSV-Scanner: {exc}",
            execution_mode=exec_mode,
        )

    findings: list[NormalizedFinding] = []
    for result in data.get("results", []):
        source_path = _relative_path((result.get("source") or {}).get("path", "dependencies"), source_dir)
        for pkg_entry in result.get("packages", []):
            pkg = pkg_entry.get("package") or {}
            pkg_name = pkg.get("name", "unknown-package")
            pkg_version = pkg.get("version", "unknown")
            for vuln in pkg_entry.get("vulnerabilities", []):
                vuln_id = vuln.get("id", "OSV-ADVISORY")
                fixed_ver = _extract_fixed_version(vuln)
                summary = vuln.get("summary") or vuln.get("details") or "Known vulnerable dependency version."
                findings.append(
                    NormalizedFinding(
                        title=f"{vuln_id}: {pkg_name}=={pkg_version}",
                        description=summary[:1000],
                        severity=_extract_severity(vuln),
                        vulnerability_type="Vulnerable Dependency",
                        file_path=source_path,
                        line_number=None,
                        cwe_id="CWE-1104",
                        scanner_name="osv",
                        recommendation=f"Upgrade {pkg_name} from {pkg_version} to {fixed_ver}.",
                        evidence=f"Package={pkg_name}, Installed={pkg_version}, Fixed={fixed_ver}, Advisory={vuln_id}",
                    )
                )

    return ScannerResult(
        scanner_name="osv",
        status="COMPLETED",
        findings=findings,
        execution_mode=exec_mode,
    )
