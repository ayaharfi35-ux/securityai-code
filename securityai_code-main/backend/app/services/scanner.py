import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Tuple

from app.core.config import get_settings
from app.services.bandit_service import is_bandit_available, run_bandit_scan
from app.services.dependency_scanner import is_osv_available, run_dependency_scan
from app.services.gitleaks_service import is_gitleaks_available, run_gitleaks_scan
from app.services.lab_sast_service import run_pattern_sast_scan
from app.services.scanner_types import NormalizedFinding, ScannerResult
from app.services.semgrep_service import is_semgrep_available, run_semgrep_scan

SUPPORTED_SCANNERS: Dict[str, Callable[[Path, bool], ScannerResult]] = {
    "pattern_sast": run_pattern_sast_scan,
    "bandit": run_bandit_scan,
    "semgrep": run_semgrep_scan,
    "gitleaks": run_gitleaks_scan,
    "osv": run_dependency_scan,
}


def is_docker_available() -> bool:
    try:
        proc = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=5)
        return proc.returncode == 0
    except Exception:
        return False


def get_scanner_availability() -> dict:
    """Return live host/container availability for each integrated security scanner."""
    settings = get_settings()
    docker_ok = is_docker_available()
    mode = settings.SCANNER_EXECUTION_MODE

    checks = [
        ("pattern_sast", True, "Java & Python Lab SAST pattern baseline (CWE-89, CWE-78, CWE-79, CWE-502, CWE-327)"),
        ("bandit", is_bandit_available(), "Python AST security analyzer (built into backend venv)"),
        ("semgrep", is_semgrep_available() or (mode in ("docker", "auto") and docker_ok), "Multi-language SAST engine"),
        ("gitleaks", is_gitleaks_available() or (mode in ("docker", "auto") and docker_ok), "Secret and credential scanner"),
        ("osv", is_osv_available() or (mode in ("docker", "auto") and docker_ok), "Dependency vulnerability scanner (OSV-Scanner)"),
    ]
    items = []
    for name, avail, desc in checks:
        exec_mode = "docker" if (mode == "docker" and docker_ok and name != "pattern_sast") else ("local" if avail else "unavailable")
        items.append(
            {
                "name": name,
                "available": avail,
                "mode": exec_mode,
                "details": desc if avail else f"{desc} — CLI binary not found locally and Docker daemon unavailable.",
            }
        )
    return {
        "execution_mode": mode,
        "docker_available": docker_ok,
        "scanners": items,
    }


def execute_security_scans(
    source_dir: Path,
    selected_scanners: List[str] | None = None,
) -> Tuple[List[NormalizedFinding], Dict[str, dict], bool, str | None]:
    """Run requested security scanners, normalize findings, and detect scanner failures."""
    requested = [s.strip().lower() for s in (selected_scanners or ["pattern_sast", "bandit"]) if s.strip()]
    invalid = [s for s in requested if s not in SUPPORTED_SCANNERS]
    if invalid:
        return [], {}, False, f"Unsupported scanners requested: {', '.join(invalid)}"
    if not requested:
        return [], {}, False, "At least one scanner must be selected."

    docker_ok = is_docker_available() if get_settings().SCANNER_EXECUTION_MODE in ("docker", "auto") else False

    all_findings: List[NormalizedFinding] = []
    scanner_status: Dict[str, dict] = {}
    errors: List[str] = []
    completed_count = 0

    for scanner_name in requested:
        runner = SUPPORTED_SCANNERS[scanner_name]
        result = runner(source_dir, docker_ok)
        scanner_status[scanner_name] = {
            "status": result.status,
            "findings_count": len(result.findings),
            "execution_mode": result.execution_mode,
            "error": result.error_message,
        }
        if result.status == "COMPLETED":
            completed_count += 1
            all_findings.extend(result.findings)
        else:
            errors.append(f"{scanner_name} ({result.status}): {result.error_message}")

    if errors or completed_count == 0:
        return all_findings, scanner_status, False, "; ".join(errors)

    return all_findings, scanner_status, True, None
