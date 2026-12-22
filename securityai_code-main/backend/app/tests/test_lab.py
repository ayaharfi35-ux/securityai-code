import json
from app.models.vulnerability import Vulnerability
from app.services.ai_service import generate_vulnerability_guidance
from app.tests.conftest import register_and_login


def test_lab_snippet_analysis_java_and_python_grouped_by_cwe(client):
    headers = register_and_login(client, "lab_user@example.com")

    java_code = """
public ResultSet getUser(Connection conn, String user) throws SQLException {
    Statement stmt = conn.createStatement();
    String sql = "SELECT * FROM users WHERE name = '" + user + "'";
    return stmt.executeQuery(sql);
}
"""
    res = client.post(
        "/api/v1/lab/analyze-snippet",
        json={"code": java_code, "language": "java"},
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["language"] == "java"
    assert data["total_findings"] >= 1
    assert data["grouped_findings"][0]["cwe_id"] == "CWE-89"
    assert data["ml_classification"]["predicted_label"] == "CWE-89"
    assert "not represent an exhaustive" in data["disclaimer"].lower()


def test_patch_validation_eliminates_cwe(client):
    headers = register_and_login(client, "patch_user@example.com")

    unsafe_py = 'def q(c, u):\n    c.execute(f"SELECT * FROM users WHERE name = \'{u}\'")'
    bad_val = client.post(
        "/api/v1/lab/validate-fix",
        json={"fixed_code": unsafe_py, "target_cwe": "CWE-89", "language": "python"},
        headers=headers,
    ).json()
    assert bad_val["is_valid"] is False

    safe_py = 'def q(c, u):\n    c.execute("SELECT * FROM users WHERE name = ?", (u,))'
    good_val = client.post(
        "/api/v1/lab/validate-fix",
        json={"fixed_code": safe_py, "target_cwe": "CWE-89", "language": "python"},
        headers=headers,
    ).json()
    assert good_val["is_valid"] is True
    assert good_val["syntax_ok"] is True
    assert good_val["sast_clean"] is True


def test_benchmark_evaluation_metrics_and_soutenance_demo(client):
    headers = register_and_login(client, "eval_user@example.com")

    eval_res = client.get("/api/v1/lab/evaluate", headers=headers)
    assert eval_res.status_code == 200
    ev = eval_res.json()
    assert ev["dataset"]["train_count"] >= 20
    assert ev["dataset"]["test_count"] >= 8
    assert ev["approaches"]["sast_baseline"]["macro_f1"] >= 0.8
    assert ev["approaches"]["ml_tfidf"]["macro_f1"] >= 0.7
    assert ev["fix_validation"]["validated_fix_rate"] == 1.0

    demo_res = client.post("/api/v1/lab/soutenance-demo", headers=headers)
    assert demo_res.status_code == 200
    demo = demo_res.json()
    assert "CWE-89" in demo["before_fix"]["detected_cwes"]
    assert "CWE-78" in demo["before_fix"]["detected_cwes"]
    assert demo["before_fix"]["pytest_passed"] is False
    assert demo["after_fix"]["findings_count"] == 0
    assert demo["after_fix"]["pytest_passed"] is True


def test_ollama_local_llm_integration_mock(monkeypatch):
    class FakeResp:
        status_code = 200

        def json(self):
            return {
                "message": {
                    "content": json.dumps(
                        {
                            "explanation": "Local Ollama detected unparameterized SQL.",
                            "impact": "Data breach risk.",
                            "root_cause": "String interpolation in SQL.",
                            "suggested_fix": "Use bound parameters.",
                            "secure_pattern": "cursor.execute('SELECT * FROM t WHERE id=?', (x,))",
                            "priority": "IMMEDIATE",
                        }
                    )
                }
            }

    monkeypatch.setattr("app.services.ai_service.is_ollama_available", lambda: True)
    monkeypatch.setattr("app.services.ai_service.requests.post", lambda *a, **kw: FakeResp())

    vuln = Vulnerability(
        analysis_id=1,
        title="SQL Injection",
        description="Unsafe SQL query",
        severity="CRITICAL",
        vulnerability_type="SQL Injection",
        file_path="app.py",
        line_number=10,
        cwe_id="CWE-89",
        scanner_name="pattern_sast",
        recommendation="Use prepared statements",
        evidence="cursor.execute(f'SELECT * FROM users WHERE name={u}')",
    )
    res = generate_vulnerability_guidance(vuln)
    assert res.is_fallback is False
    assert res.provider.startswith("ollama:")
    assert "Ollama" in res.explanation
