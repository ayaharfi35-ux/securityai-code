from dataclasses import dataclass, field
import re
from typing import Optional

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_SECRET_PATTERNS = [
    # Private key blocks
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    # Bearer / JWT tokens
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-_\.=]{16,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"), "[REDACTED_JWT]"),
    # OpenAI / AWS / GitHub / Stripe / Generic key prefixes
    (re.compile(r"\b(sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})\b"), "[REDACTED_SECRET]"),
    # Key=value or key: value secret assignments
    (
        re.compile(r"""(?i)\b(password|passwd|pwd|secret|api_key|apikey|token|access_token|auth_token|private_key|db_password)\b(\s*[:=]\s*)(["']?)([^"'\s\r\n,;]{4,})\3"""),
        r"\1\2\3[REDACTED]\3",
    ),
    # Database URL credentials user:pass@host
    (re.compile(r"(?i)([a-z0-9+]+://[^:\s/]+:)([^@\s/]+)(@)"), r"\1[REDACTED]\3"),
]


def redact_secrets(text: Optional[str]) -> str:
    """Mask potential credentials, tokens, and private keys before persistence or AI prompting."""
    if not text:
        return ""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def normalize_severity(raw_severity: Optional[str]) -> str:
    """Normalize arbitrary scanner severity labels into CRITICAL/HIGH/MEDIUM/LOW/INFO."""
    if not raw_severity:
        return "MEDIUM"
    val = raw_severity.strip().upper()
    mapping = {
        "CRITICAL": "CRITICAL",
        "CRIT": "CRITICAL",
        "ERROR": "HIGH",
        "HIGH": "HIGH",
        "WARNING": "MEDIUM",
        "WARN": "MEDIUM",
        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",
        "LOW": "LOW",
        "NOTE": "LOW",
        "INFO": "INFO",
        "INFORMATIONAL": "INFO",
    }
    return mapping.get(val, "MEDIUM")


@dataclass
class NormalizedFinding:
    title: str
    description: str
    severity: str
    vulnerability_type: str
    file_path: str
    line_number: Optional[int]
    cwe_id: Optional[str]
    scanner_name: str
    recommendation: str
    evidence: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.evidence = redact_secrets(self.evidence)[:2000]
        self.description = redact_secrets(self.description)


@dataclass
class ScannerResult:
    scanner_name: str
    status: str  # COMPLETED | FAILED | UNAVAILABLE
    findings: list[NormalizedFinding] = field(default_factory=list)
    error_message: Optional[str] = None
    execution_mode: str = "local"
