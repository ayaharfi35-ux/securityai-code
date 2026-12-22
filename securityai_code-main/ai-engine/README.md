# SecureCode-AI Engine

This directory holds prompt templates and configuration guidelines for the AI security explanation and remediation service (`backend/app/services/ai_service.py`).

## Design Principles

- **Evidence-grounded**: Prompts only analyze verified findings produced by Semgrep, Gitleaks, OSV-Scanner, and Bandit.
- **Secret redaction**: Before sending any context to OpenAI, potential credentials, tokens, private keys, and high-entropy secrets are masked with `[REDACTED]`.
- **Fallback mode**: When `OPENAI_API_KEY` is omitted or unreachable, SecureCode-AI switches cleanly to a deterministic, CWE-aware defensive fallback mode so the platform remains functional and testable offline.
- **Human-in-the-loop**: Every AI response is marked with a disclaimer stating that recommendations require developer review.
