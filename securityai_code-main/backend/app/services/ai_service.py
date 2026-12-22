import json
from dataclasses import dataclass
from typing import Optional

from openai import OpenAI
import requests

from app.core.config import ROOT_DIR, get_settings
from app.models.vulnerability import Vulnerability
from app.services.scanner_types import redact_secrets

DISCLAIMER_TEXT = (
    "AI-generated recommendation; developer review required before applying to production. "
    "Automated lab analysis does not replace an exhaustive manual security audit."
)

_SYSTEM_PROMPT_FILE = ROOT_DIR / "ai-engine" / "prompts" / "vulnerability_system.txt"
_USER_PROMPT_FILE = ROOT_DIR / "ai-engine" / "prompts" / "vulnerability_user.txt"

_DEFAULT_SYSTEM_PROMPT = (
    "You are SecureCode-AI, a defensive application security assistant. "
    "Explain verified static analysis, secret detection, and dependency vulnerabilities strictly from evidence. "
    "Never invent findings or provide offensive exploits. Return valid JSON with keys: "
    "explanation, impact, root_cause, suggested_fix, secure_pattern, priority."
)

_CWE_PLAYBOOK: dict[str, dict[str, str]] = {
    "CWE-89": {
        "impact": "Attackers may manipulate SQL query structure to read, modify, or delete unauthorized database records.",
        "root_cause": "Untrusted input is concatenated or formatted directly into a SQL statement instead of being bound as a parameter.",
        "suggested_fix": "Replace string formatting/concatenation with parameterized queries (PreparedStatement in Java or ?/%s placeholders in Python) and validate input types.",
        "secure_pattern": 'cursor.execute("SELECT id, role FROM users WHERE username = ?", (username,))',
    },
    "CWE-78": {
        "impact": "Untrusted input passed into a shell invocation can lead to arbitrary OS command execution under the application service account.",
        "root_cause": "Use of shell=True, os.system, or Runtime.exec with concatenated strings exposes input to shell metacharacter interpretation.",
        "suggested_fix": "Use subprocess.run with an explicit argument list and shell=False (or ProcessBuilder without shell in Java), plus strict allowlist regex validation.",
        "secure_pattern": 'subprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)',
    },
    "CWE-79": {
        "impact": "Unsanitized user input rendered as HTML/DOM can execute malicious scripts in a victim's browser session.",
        "root_cause": "Direct assignment to innerHTML or raw HTML interpolation bypasses context-aware output encoding.",
        "suggested_fix": "Use html.escape() in Python, Encode.forHtml() in Java Servlets, or textContent in JS before rendering untrusted data.",
        "secure_pattern": 'return f"<html><h1>Welcome {html.escape(username)}</h1></html>"',
    },
    "CWE-502": {
        "impact": "Deserializing untrusted binary or YAML payloads can trigger arbitrary code execution or object injection.",
        "root_cause": "Unsafe deserializers such as pickle.loads or yaml.load reconstruct arbitrary object types during parsing.",
        "suggested_fix": "Replace pickle/unsafe YAML loaders with JSON or yaml.safe_load and validate parsed schemas with Pydantic.",
        "secure_pattern": "data = json.loads(raw_text)  # or yaml.safe_load(raw_text)",
    },
    "CWE-327": {
        "impact": "Broken or weak cryptographic primitives (MD5, SHA-1, ECB mode) are vulnerable to collision or brute-force attacks.",
        "root_cause": "Legacy hash or cipher algorithms lack modern collision resistance or password-stretching work factors.",
        "suggested_fix": "Use SHA-256/SHA-3 for integrity checks and Argon2id or bcrypt for password hashing.",
        "secure_pattern": "from argon2 import PasswordHasher\nhashed = PasswordHasher().hash(password)",
    },
    "CWE-798": {
        "impact": "Hardcoded credentials committed to source code can be extracted by anyone with repository or artifact access.",
        "root_cause": "Secrets, API keys, or passwords were embedded directly in source files instead of runtime configuration.",
        "suggested_fix": "Revoke and rotate the exposed credential immediately, remove it from source history, and load via environment variables or a secret manager.",
        "secure_pattern": 'api_key = os.environ["SERVICE_API_KEY"]',
    },
    "CWE-1104": {
        "impact": "Outdated or unmaintained third-party packages with known CVEs expose the application to publicly documented security flaws.",
        "root_cause": "Dependency manifest pins or resolves a package version containing known security advisories.",
        "suggested_fix": "Upgrade the affected dependency to the patched version and re-run automated dependency and regression tests.",
        "secure_pattern": "# Pin patched minimum version in requirements.txt / package.json and verify lockfile integrity.",
    },
}


@dataclass
class AIExplanationResult:
    explanation: str
    impact: str
    root_cause: str
    suggested_fix: str
    secure_pattern: str
    priority: str
    is_fallback: bool
    provider: str = "fallback"
    disclaimer: str = DISCLAIMER_TEXT


def is_ollama_available() -> bool:
    settings = get_settings()
    try:
        resp = requests.get(f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/tags", timeout=1.5)
        return resp.status_code == 200
    except Exception:
        return False


def _load_prompts(vuln: Vulnerability) -> tuple[str, str]:
    system_prompt = _SYSTEM_PROMPT_FILE.read_text(encoding="utf-8") if _SYSTEM_PROMPT_FILE.exists() else _DEFAULT_SYSTEM_PROMPT
    redacted_evidence = redact_secrets(vuln.evidence or "")
    redacted_desc = redact_secrets(vuln.description)

    if _USER_PROMPT_FILE.exists():
        template = _USER_PROMPT_FILE.read_text(encoding="utf-8")
        user_prompt = template.format(
            scanner_name=vuln.scanner_name,
            title=vuln.title,
            severity=vuln.severity,
            vulnerability_type=vuln.vulnerability_type,
            cwe_id=vuln.cwe_id or "Not specified",
            file_path=vuln.file_path or "N/A",
            line_number=vuln.line_number or "N/A",
            description=redacted_desc,
            recommendation=redact_secrets(vuln.recommendation),
            redacted_evidence=redacted_evidence or "No code snippet captured.",
        )
    else:
        user_prompt = (
            f"Scanner: {vuln.scanner_name}\nTitle: {vuln.title}\nSeverity: {vuln.severity}\n"
            f"Type: {vuln.vulnerability_type}\nCWE: {vuln.cwe_id or 'N/A'}\n"
            f"File: {vuln.file_path} (Line {vuln.line_number})\n"
            f"Description: {redacted_desc}\nEvidence:\n{redacted_evidence}"
        )
    return system_prompt, user_prompt


def _priority_from_severity(severity: str) -> str:
    return {
        "CRITICAL": "IMMEDIATE",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "INFO": "LOW",
    }.get(severity.upper(), "MEDIUM")


def _parse_json_guidance(raw_content: str, severity: str, provider: str) -> Optional[AIExplanationResult]:
    try:
        parsed = json.loads(raw_content)
    except json.JSONDecodeError:
        return None
    required_fields = ("explanation", "impact", "suggested_fix")
    if not all(isinstance(parsed.get(k), str) and parsed.get(k).strip() for k in required_fields):
        return None
    return AIExplanationResult(
        explanation=parsed["explanation"].strip(),
        impact=parsed["impact"].strip(),
        root_cause=str(parsed.get("root_cause") or "").strip() or "See explanation.",
        suggested_fix=parsed["suggested_fix"].strip(),
        secure_pattern=str(parsed.get("secure_pattern") or "").strip(),
        priority=str(parsed.get("priority") or _priority_from_severity(severity)).upper(),
        is_fallback=False,
        provider=provider,
        disclaimer=DISCLAIMER_TEXT,
    )


def _query_ollama(system_prompt: str, user_prompt: str, severity: str) -> Optional[AIExplanationResult]:
    settings = get_settings()
    try:
        resp = requests.post(
            f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/chat",
            json={
                "model": settings.OLLAMA_MODEL,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "format": "json",
                "stream": False,
                "options": {"temperature": 0.2},
            },
            timeout=settings.OPENAI_TIMEOUT_SECONDS,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        content = ((data.get("message") or {}).get("content") or "").strip()
        if not content:
            return None
        return _parse_json_guidance(content, severity, provider=f"ollama:{settings.OLLAMA_MODEL}")
    except Exception:
        return None


def _query_openai(system_prompt: str, user_prompt: str, severity: str) -> Optional[AIExplanationResult]:
    settings = get_settings()
    api_key = (settings.OPENAI_API_KEY or "").strip()
    if not api_key:
        return None
    try:
        client = OpenAI(api_key=api_key, timeout=settings.OPENAI_TIMEOUT_SECONDS)
        response = client.chat.completions.create(
            model=settings.OPENAI_MODEL,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object"},
            temperature=0.2,
        )
        content = response.choices[0].message.content if response.choices else None
        if not content:
            return None
        return _parse_json_guidance(content, severity, provider=f"openai:{settings.OPENAI_MODEL}")
    except Exception:
        return None


def build_fallback_explanation(vuln: Vulnerability, reason: Optional[str] = None) -> AIExplanationResult:
    """Generate a deterministic, evidence-grounded defensive fallback explanation without external API."""
    cwe_key = (vuln.cwe_id or "").upper().split(":")[0].strip()
    playbook = _CWE_PLAYBOOK.get(cwe_key)

    explanation = (
        f"[{vuln.scanner_name.upper()} | {vuln.severity}] {vuln.title} was detected in "
        f"`{vuln.file_path or 'project source'}`"
        f"{f' at line {vuln.line_number}' if vuln.line_number else ''}. "
        f"{redact_secrets(vuln.description)}"
    )
    if reason:
        explanation += f" (Fallback demonstration mode active: {reason})"

    impact = (
        playbook["impact"]
        if playbook
        else f"This {vuln.severity.lower()} severity {vuln.vulnerability_type.lower()} issue could weaken application security posture or expose sensitive operations if reachable by untrusted input."
    )
    root_cause = (
        playbook["root_cause"]
        if playbook
        else "The flagged code or configuration violates secure coding defaults checked by the static analyzer."
    )
    suggested_fix = (
        playbook["suggested_fix"]
        if playbook
        else (redact_secrets(vuln.recommendation) or "Review the flagged location, validate untrusted inputs, and replace unsafe APIs with secure alternatives.")
    )
    secure_pattern = (
        playbook["secure_pattern"]
        if playbook
        else "# Validate inputs at trust boundaries and prefer safe parameterized / standard-library APIs."
    )

    return AIExplanationResult(
        explanation=explanation,
        impact=impact,
        root_cause=root_cause,
        suggested_fix=suggested_fix,
        secure_pattern=secure_pattern,
        priority=_priority_from_severity(vuln.severity),
        is_fallback=True,
        provider="fallback",
        disclaimer=DISCLAIMER_TEXT,
    )


def generate_vulnerability_guidance(vuln: Vulnerability) -> AIExplanationResult:
    """Use Ollama (local LLM) or OpenAI SDK when available, falling back deterministically when offline."""
    settings = get_settings()
    provider = settings.GENAI_PROVIDER.strip().lower()
    system_prompt, user_prompt = _load_prompts(vuln)

    if provider in ("ollama", "auto") and is_ollama_available():
        ollama_res = _query_ollama(system_prompt, user_prompt, vuln.severity)
        if ollama_res is not None:
            return ollama_res

    if provider in ("openai", "auto") and (settings.OPENAI_API_KEY or "").strip():
        openai_res = _query_openai(system_prompt, user_prompt, vuln.severity)
        if openai_res is not None:
            return openai_res

    return build_fallback_explanation(
        vuln,
        reason="Local Ollama server and OPENAI_API_KEY are not configured",
    )


def generate_analysis_executive_summary(
    project_name: str,
    total_findings: int,
    counts: dict[str, int],
    scanners_used: list[str],
) -> tuple[str, bool]:
    """Generate a concise executive security summary for an analysis."""
    settings = get_settings()
    api_key = (settings.OPENAI_API_KEY or "").strip()
    if total_findings == 0:
        return (
            f"Automated security analysis for '{project_name}' using {', '.join(scanners_used)} completed with 0 detected vulnerabilities. "
            "Continue enforcing secure coding checks in CI/CD and periodic dependency audits.",
            True,
        )

    fallback_summary = (
        f"Security analysis for '{project_name}' identified {total_findings} total finding(s) across {', '.join(scanners_used)}: "
        f"{counts.get('CRITICAL', 0)} Critical, {counts.get('HIGH', 0)} High, "
        f"{counts.get('MEDIUM', 0)} Medium, {counts.get('LOW', 0)} Low, and {counts.get('INFO', 0)} Info. "
        "Prioritize immediate remediation of Critical and High severity findings before release. "
        f"({DISCLAIMER_TEXT})"
    )
    if not api_key:
        return fallback_summary, True

    try:
        client = OpenAI(api_key=api_key, timeout=settings.OPENAI_TIMEOUT_SECONDS)
        prompt = (
            f"Summarize the defensive security posture for project '{project_name}' with {total_findings} verified findings: "
            f"Critical={counts.get('CRITICAL', 0)}, High={counts.get('HIGH', 0)}, Medium={counts.get('MEDIUM', 0)}, "
            f"Low={counts.get('LOW', 0)}, Info={counts.get('INFO', 0)} from scanners {', '.join(scanners_used)}. "
            "Provide 3 concise sentences covering risk level and remediation priority."
        )
        response = client.chat.completions.create(
            model=settings.OPENAI_MODEL,
            messages=[
                {"role": "system", "content": "You are a defensive cybersecurity advisor writing an executive summary."},
                {"role": "user", "content": prompt},
            ],
            temperature=0.2,
        )
        text = (response.choices[0].message.content or "").strip() if response.choices else ""
        if text:
            return f"{text} ({DISCLAIMER_TEXT})", False
    except Exception:
        pass
    return fallback_summary, True
