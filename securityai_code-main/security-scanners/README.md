# Security Scanners Configuration

SecureCode-AI integrates four defensive security analysis tools:

1. **Semgrep** (`security-scanners/semgrep/rules.yml`): Multi-language SAST for SQLi, XSS, command injection, insecure deserialization, weak cryptography, and misconfigurations.
2. **Gitleaks** (`security-scanners/gitleaks/gitleaks.toml`): Secret and credential detection across source files (all matched values are redacted before storage).
3. **OSV-Scanner** (`security-scanners/osv/osv-scanner.toml`): Dependency vulnerability analysis for `requirements.txt`, `package.json`, `package-lock.json`, `pyproject.toml`, and `pom.xml`.
4. **Bandit**: Python-specific AST security analyzer.

## Container Isolation

When `SCANNER_EXECUTION_MODE=docker`, scanners execute inside ephemeral, non-root containers (`--network=none`, `--read-only`, `--cap-drop=ALL`, CPU/memory caps, timeout enforced) without mounting the host Docker socket.
