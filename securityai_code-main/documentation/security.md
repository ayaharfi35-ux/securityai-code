# Security Controls & Threat Mitigations

## Authentication & Authorization
- **Argon2id Hashing**: Passwords are hashed via `argon2-cffi` (`time_cost=2, memory_cost=65536, parallelism=2`); plaintext passwords are never stored or logged.
- **JWT Validation**: HS256 signed tokens with expiration (`exp`), issued-at (`iat`), and `type=access` verification.
- **IDOR Prevention**: Every project, analysis, vulnerability, AI suggestion, and PDF report endpoint checks `project.owner_id == current_user.id` (unless `role == "admin"`).

## Upload & Extraction Hardening
- **Extension & Magic-Byte Allowlist**: Rejects executable binaries (`MZ`, `\x7fELF`, Mach-O) and null-byte payloads.
- **ZIP Slip Protection**: Rejects absolute paths, drive letters, and `..` traversal segments; verifies resolved target paths stay within the extraction root.
- **Symlink Rejection**: Inspects UNIX file mode bits in `ZipInfo.external_attr` and rejects `S_IFLNK` entries.
- **ZIP Bomb Protection**: Enforces maximum file count (`2000`) and maximum uncompressed size (`100 MB`).
- **Non-Execution**: Uploaded source code is never executed or imported; temporary extraction directories are deleted after analysis.

## Scanner & AI Safeguards
- **Container Isolation**: Docker mode uses `--rm --read-only --network=none --user 1000:1000 --cap-drop=ALL --security-opt no-new-privileges:true` with CPU/memory caps and never mounts `/var/run/docker.sock`.
- **Secret Redaction**: Credentials, tokens, JWTs, private keys, and DB connection passwords are masked with `[REDACTED]` before storage and before AI prompt construction.
- **Honest Failure Reporting**: Scanner execution failures or unavailable tools prevent an analysis from being marked `COMPLETED`.
- **Human Review Disclaimer**: All AI-generated guidance carries an explicit developer-review requirement notice.
