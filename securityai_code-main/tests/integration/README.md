# Integration Tests

End-to-end tests in this directory verify the full SecureCode-AI workflow across authentication, project creation, safe ZIP extraction, Bandit static analysis, AI fallback explanations, and ReportLab PDF generation.

Run with:

```powershell
.\backend\venv\Scripts\python.exe -m pytest tests\integration -v
```
