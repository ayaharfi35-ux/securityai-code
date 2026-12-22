import re
from pathlib import Path
from typing import Iterable, Optional

from app.services.scanner_types import NormalizedFinding, ScannerResult

_PYTHON_RULES = [
    {
        "id": "SAST-PY-CWE89-SQLI",
        "cwe_id": "CWE-89",
        "severity": "CRITICAL",
        "title": "Python SQL Injection via Dynamic Query Formatting",
        "vulnerability_type": "SQL Injection",
        "pattern": re.compile(
            r"""(SELECT|INSERT|UPDATE|DELETE)\b[^\n]*(f["']|["']\s*\+|["']\s*%\s*[a-zA-Z0-9_(]|\.format\s*\()|\bexecute\s*\(\s*(f["']|["'][^"']*["']\s*(\+|%|\.format))""",
            re.IGNORECASE,
        ),
        "exclude": re.compile(r"(\?|%s)\s*['\"]\s*,\s*\("),
        "description": "SQL query built via string concatenation, %, .format(), or f-string allows attacker-controlled SQL injection.",
        "recommendation": "Use parameterized queries with placeholders (? or %s) and pass values as a tuple.",
    },
    {
        "id": "SAST-PY-CWE78-CMDI",
        "cwe_id": "CWE-78",
        "severity": "CRITICAL",
        "title": "Python OS Command Injection (shell=True / os.system)",
        "vulnerability_type": "OS Command Injection",
        "pattern": re.compile(r"\bsubprocess\.(run|Popen|call|check_output)\s*\([^\n]*shell\s*=\s*True|\bos\.system\s*\("),
        "exclude": None,
        "description": "Executing OS commands with shell=True or os.system exposes arguments to shell metacharacter injection.",
        "recommendation": "Use subprocess.run([...], shell=False) with a fixed argument list and validate input with an allowlist.",
    },
    {
        "id": "SAST-PY-CWE79-XSS",
        "cwe_id": "CWE-79",
        "severity": "HIGH",
        "title": "Python Unescaped HTML Output (Reflected XSS)",
        "vulnerability_type": "Cross-Site Scripting (XSS)",
        "pattern": re.compile(
            r"""(f["'][^"']*<(html|div|p|span|h1|h2|body)[^>]*>[^"']*\{[^}]+\}|Markup\s*\(\s*["'][^"']*<|["']<[^"']+>["']\s*\+|\.format\s*\()""",
            re.IGNORECASE,
        ),
        "exclude": re.compile(r"html\.escape\s*\(|markupsafe\.escape\s*\("),
        "description": "Untrusted input interpolated into raw HTML without context-aware escaping can execute malicious scripts.",
        "recommendation": "Escape dynamic values with html.escape() or use an auto-escaping template engine.",
    },
    {
        "id": "SAST-PY-CWE502-DESER",
        "cwe_id": "CWE-502",
        "severity": "HIGH",
        "title": "Python Unsafe Deserialization (pickle / yaml.load)",
        "vulnerability_type": "Insecure Deserialization",
        "pattern": re.compile(r"\bpickle\.(loads|load)\s*\(|\byaml\.load\s*\("),
        "exclude": re.compile(r"yaml\.safe_load|Loader\s*=\s*yaml\.SafeLoader"),
        "description": "Deserializing untrusted payloads via pickle or unsafe yaml.load can trigger arbitrary code execution.",
        "recommendation": "Replace pickle with JSON or yaml.safe_load and validate parsed structures.",
    },
    {
        "id": "SAST-PY-CWE327-HASH",
        "cwe_id": "CWE-327",
        "severity": "MEDIUM",
        "title": "Python Weak Cryptographic Hash (MD5 / SHA-1)",
        "vulnerability_type": "Weak Cryptography",
        "pattern": re.compile(r"\bhashlib\.(md5|sha1)\s*\("),
        "exclude": None,
        "description": "MD5 and SHA-1 are cryptographically broken for integrity and unsuitable for password hashing.",
        "recommendation": "Use Argon2id/bcrypt for passwords and SHA-256/SHA-3 for cryptographic digests.",
    },
]

_JAVA_RULES = [
    {
        "id": "SAST-JAVA-CWE89-SQLI",
        "cwe_id": "CWE-89",
        "severity": "CRITICAL",
        "title": "Java JDBC Statement SQL Injection",
        "vulnerability_type": "SQL Injection",
        "pattern": re.compile(
            r"""(\bStatement\b|\bcreateStatement\s*\(|\bexecuteQuery\s*\(|\bexecuteUpdate\s*\(|\bexecute\s*\()[^\n]*|(SELECT|INSERT|UPDATE|DELETE)\b[^\n]*["']\s*\+""",
            re.IGNORECASE,
        ),
        "context_required": re.compile(r"""(\+\s*[a-zA-Z_]|String\.format\s*\()"""),
        "exclude": re.compile(r"\bPreparedStatement\b"),
        "description": "SQL command constructed by concatenating or formatting untrusted strings into a JDBC Statement.",
        "recommendation": "Replace Statement concatenation with PreparedStatement and bind parameters via setString()/setInt().",
    },
    {
        "id": "SAST-JAVA-CWE78-CMDI",
        "cwe_id": "CWE-78",
        "severity": "CRITICAL",
        "title": "Java OS Command Injection (Runtime.exec / Shell ProcessBuilder)",
        "vulnerability_type": "OS Command Injection",
        "pattern": re.compile(
            r"""Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(\s*["'](sh|/bin/sh|bash|cmd|cmd\.exe)["']""",
            re.IGNORECASE,
        ),
        "context_required": None,
        "exclude": None,
        "description": "Passing dynamic strings to Runtime.exec() or invoking a shell inside ProcessBuilder enables OS command injection.",
        "recommendation": "Avoid invoking shells (sh/cmd); validate arguments strictly against an allowlist and pass discrete tokens to ProcessBuilder.",
    },
    {
        "id": "SAST-JAVA-CWE79-XSS",
        "cwe_id": "CWE-79",
        "severity": "HIGH",
        "title": "Java Servlet Unescaped HTML Response (Reflected XSS)",
        "vulnerability_type": "Cross-Site Scripting (XSS)",
        "pattern": re.compile(
            r"""(getWriter\(\)\.(print|println|write|format)|out\.(print|println|write|format))\s*\([^\n]*<[^>\n]+>""",
            re.IGNORECASE,
        ),
        "context_required": re.compile(r"""(\+\s*[a-zA-Z_]|%\s*s)"""),
        "exclude": re.compile(r"Encode\.forHtml|StringEscapeUtils\.escapeHtml"),
        "description": "Writing unescaped HTTP request parameters or headers into an HTML Servlet response enables XSS.",
        "recommendation": "Encode dynamic output with OWASP Java Encoder (Encode.forHtml(...)) before writing to the response.",
    },
]


def detect_language(filename_or_code: str, explicit_language: Optional[str] = None) -> str:
    if explicit_language and explicit_language.strip().lower() in ("java", "python"):
        return explicit_language.strip().lower()
    lower = filename_or_code.lower()
    if lower.endswith(".java") or "public class " in lower or "httpservletrequest" in lower or "preparedstatement" in lower or "runtime.getruntime()" in lower:
        return "java"
    return "python"


def analyze_code_snippet_sast(
    code: str,
    language: Optional[str] = None,
    file_path: str = "snippet",
) -> list[NormalizedFinding]:
    """Run deterministic Java/Python pattern SAST rules on a code snippet and return normalized findings."""
    lang = detect_language(code if file_path == "snippet" else file_path, language)
    rules = _JAVA_RULES if lang == "java" else _PYTHON_RULES
    lines = code.splitlines()
    findings: list[NormalizedFinding] = []

    # Check whole-snippet exclusions for multi-line patterns (e.g. PreparedStatement or Encode.forHtml)
    has_java_safe_sql = lang == "java" and "PreparedStatement" in code and "createStatement" not in code
    has_java_safe_xss = lang == "java" and ("Encode.forHtml" in code or "escapeHtml" in code)
    has_py_safe_xss = lang == "python" and ("html.escape(" in code or "markupsafe.escape(" in code)

    for line_idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        for rule in rules:
            if rule["cwe_id"] == "CWE-89" and has_java_safe_sql:
                continue
            if rule["cwe_id"] == "CWE-79" and (has_java_safe_xss or has_py_safe_xss):
                continue
            if rule["exclude"] and rule["exclude"].search(line):
                continue

            if not rule["pattern"].search(line):
                continue

            ctx_req = rule.get("context_required")
            if ctx_req and not (ctx_req.search(line) or ctx_req.search(code)):
                continue

            # For Python SQLi multi-line variable: e.g. query = f"SELECT ..." followed by cursor.execute(query)
            if rule["id"] == "SAST-PY-CWE89-SQLI" and "execute(" in line and "?" in line and "+" not in line and "%" not in line and "f\"" not in line and "f'" not in line and ".format" not in line:
                continue

            findings.append(
                NormalizedFinding(
                    title=f"[{rule['id']}] {rule['title']}",
                    description=rule["description"],
                    severity=rule["severity"],
                    vulnerability_type=rule["vulnerability_type"],
                    file_path=file_path,
                    line_number=line_idx,
                    cwe_id=rule["cwe_id"],
                    scanner_name="pattern_sast",
                    recommendation=rule["recommendation"],
                    evidence=stripped,
                )
            )
    return findings


def _iter_source_files(source_dir: Path) -> Iterable[Path]:
    for path in source_dir.rglob("*"):
        if path.is_file() and path.suffix.lower() in (".py", ".java"):
            yield path


def run_pattern_sast_scan(source_dir: Path, docker_available: bool = False) -> ScannerResult:
    """Run built-in multi-language (Java & Python) baseline SAST rules across a directory."""
    findings: list[NormalizedFinding] = []
    for file_path in _iter_source_files(source_dir):
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            rel = str(file_path.resolve().relative_to(source_dir.resolve())).replace("\\", "/")
            lang = "java" if file_path.suffix.lower() == ".java" else "python"
            findings.extend(analyze_code_snippet_sast(content, language=lang, file_path=rel))
        except Exception as exc:
            return ScannerResult(
                scanner_name="pattern_sast",
                status="FAILED",
                error_message=f"Pattern SAST failed reading {file_path.name}: {exc}",
                execution_mode="local",
            )
    return ScannerResult(
        scanner_name="pattern_sast",
        status="COMPLETED",
        findings=findings,
        execution_mode="local",
    )
