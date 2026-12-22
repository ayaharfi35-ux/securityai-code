import ast
from collections import defaultdict
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional

from app.core.config import ROOT_DIR
from app.models.vulnerability import Vulnerability
from app.services.ai_service import generate_vulnerability_guidance
from app.services.dataset_service import load_benchmark_dataset
from app.services.lab_sast_service import analyze_code_snippet_sast, detect_language
from app.services.ml_classifier import get_ml_classifier
from app.services.scanner import execute_security_scans

TARGET_CWES = ("CWE-89", "CWE-78", "CWE-79")


def _check_syntax(code: str, language: str) -> tuple[bool, Optional[str]]:
    if not code.strip():
        return False, "Fixed code is empty."
    if language == "python":
        try:
            ast.parse(code)
            return True, None
        except SyntaxError as exc:
            return False, f"Python syntax error at line {exc.lineno}: {exc.msg}"
    # Basic structural balance check for Java snippets
    if code.count("{") != code.count("}") or code.count("(") != code.count(")"):
        return False, "Unbalanced braces or parentheses in Java snippet."
    return True, None


def validate_proposed_fix(
    fixed_code: str,
    target_cwe: Optional[str],
    language: str = "python",
) -> dict:
    """Validate a proposed security patch via syntax parsing, SAST re-scan, and ML classifier check."""
    lang = detect_language(fixed_code, language)
    syntax_ok, syntax_err = _check_syntax(fixed_code, lang)
    remaining = analyze_code_snippet_sast(fixed_code, language=lang, file_path=f"patched.{'java' if lang == 'java' else 'py'}")
    target_remaining = [
        f for f in remaining if not target_cwe or (f.cwe_id or "").upper() == target_cwe.upper()
    ]
    ml_pred = get_ml_classifier().predict(fixed_code, lang)

    sast_clean = len(target_remaining) == 0
    is_valid = syntax_ok and sast_clean and len(remaining) == 0

    return {
        "is_valid": is_valid,
        "syntax_ok": syntax_ok,
        "syntax_error": syntax_err,
        "sast_clean": sast_clean,
        "remaining_findings_count": len(remaining),
        "ml_predicted_label": ml_pred.predicted_label,
        "ml_safe_confidence": ml_pred.probabilities.get("SAFE", 0.0),
        "notes": (
            "Patch passes syntax validation and eliminates detected SAST findings."
            if is_valid
            else "Patch still has syntax issues or remaining SAST findings."
        ),
    }


def analyze_lab_snippet(code: str, language: Optional[str] = None, filename: Optional[str] = None) -> dict:
    """Analyze a Java/Python lab snippet using Baseline SAST + ML TF-IDF Classifier + GenAI explanations."""
    lang = detect_language(filename or code, language)
    file_label = filename or (f"lab_sample.{'java' if lang == 'java' else 'py'}")

    sast_findings = analyze_code_snippet_sast(code, language=lang, file_path=file_label)
    ml_prediction = get_ml_classifier().predict(code, lang)

    grouped_by_cwe: Dict[str, List[dict]] = defaultdict(list)
    enriched_findings: List[dict] = []

    for f in sast_findings:
        pseudo_vuln = Vulnerability(
            analysis_id=0,
            title=f.title,
            description=f.description,
            severity=f.severity,
            vulnerability_type=f.vulnerability_type,
            file_path=f.file_path,
            line_number=f.line_number,
            cwe_id=f.cwe_id,
            scanner_name=f.scanner_name,
            recommendation=f.recommendation,
            evidence=f.evidence,
        )
        ai_res = generate_vulnerability_guidance(pseudo_vuln)
        item = {
            "title": f.title,
            "severity": f.severity,
            "cwe_id": f.cwe_id or "UNCLASSIFIED",
            "vulnerability_type": f.vulnerability_type,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "scanner_name": f.scanner_name,
            "description": f.description,
            "evidence": f.evidence,
            "recommendation": f.recommendation,
            "ai_explanation": {
                "explanation": ai_res.explanation,
                "impact": ai_res.impact,
                "root_cause": ai_res.root_cause,
                "suggested_fix": ai_res.suggested_fix,
                "secure_pattern": ai_res.secure_pattern,
                "provider": ai_res.provider,
                "is_fallback": ai_res.is_fallback,
                "disclaimer": ai_res.disclaimer,
            },
        }
        enriched_findings.append(item)
        grouped_by_cwe[item["cwe_id"]].append(item)

    return {
        "language": lang,
        "filename": file_label,
        "total_findings": len(enriched_findings),
        "grouped_findings": [
            {"cwe_id": cwe, "count": len(items), "findings": items}
            for cwe, items in grouped_by_cwe.items()
        ],
        "findings": enriched_findings,
        "ml_classification": {
            "predicted_label": ml_prediction.predicted_label,
            "is_vulnerable": ml_prediction.is_vulnerable,
            "confidence": ml_prediction.confidence,
            "probabilities": ml_prediction.probabilities,
            "engine": ml_prediction.engine,
            "top_features": ml_prediction.top_features,
        },
        "disclaimer": (
            "Lab analysis combines pattern SAST baseline, TF-IDF ML classification, and AI remediation guidance. "
            "It does not represent an exhaustive security audit."
        ),
    }


def _compute_metrics_from_predictions(truths: List[str], preds: List[str]) -> dict:
    per_cwe = {}
    total_tp = 0
    total_fp = 0
    total_fn = 0
    safe_total = sum(1 for t in truths if t == "SAFE")
    safe_fp = sum(1 for t, p in zip(truths, preds) if t == "SAFE" and p != "SAFE")

    for cwe in TARGET_CWES:
        tp = sum(1 for t, p in zip(truths, preds) if t == cwe and p == cwe)
        fp = sum(1 for t, p in zip(truths, preds) if t != cwe and p == cwe)
        fn = sum(1 for t, p in zip(truths, preds) if t == cwe and p != cwe)
        precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
        f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
        per_cwe[cwe] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
        total_tp += tp
        total_fp += fp
        total_fn += fn

    macro_precision = round(sum(v["precision"] for v in per_cwe.values()) / len(TARGET_CWES), 4)
    macro_recall = round(sum(v["recall"] for v in per_cwe.values()) / len(TARGET_CWES), 4)
    macro_f1 = round(sum(v["f1"] for v in per_cwe.values()) / len(TARGET_CWES), 4)
    fpr = round(safe_fp / safe_total, 4) if safe_total else 0.0

    return {
        "per_cwe": per_cwe,
        "macro_precision": macro_precision,
        "macro_recall": macro_recall,
        "macro_f1": macro_f1,
        "false_positives_on_safe": safe_fp,
        "safe_cases_count": safe_total,
        "false_positive_rate": fpr,
    }


def evaluate_approaches() -> dict:
    """Evaluate Baseline SAST, ML TF-IDF Classifier, and Hybrid on the NIST/OWASP test split."""
    metadata, cases = load_benchmark_dataset()
    train_cases = [c for c in cases if c.split == "train"]
    test_cases = [c for c in cases if c.split == "test"]

    clf = get_ml_classifier()
    clf.fit(train_cases)

    truths = [c.cwe_id for c in test_cases]
    sast_preds: List[str] = []
    ml_preds: List[str] = []
    hybrid_preds: List[str] = []
    case_details: List[dict] = []

    for c in test_cases:
        sast_findings = analyze_code_snippet_sast(c.code, language=c.language, file_path=c.id)
        sast_cwe = next((f.cwe_id for f in sast_findings if f.cwe_id in TARGET_CWES), "SAFE")
        ml_res = clf.predict(c.code, c.language)
        hybrid_cwe = sast_cwe if sast_cwe != "SAFE" else ml_res.predicted_label

        sast_preds.append(sast_cwe)
        ml_preds.append(ml_res.predicted_label)
        hybrid_preds.append(hybrid_cwe)

        case_details.append(
            {
                "id": c.id,
                "title": c.title,
                "source_dataset": c.source_dataset,
                "language": c.language,
                "expected": c.cwe_id,
                "sast_predicted": sast_cwe,
                "ml_predicted": ml_res.predicted_label,
                "ml_confidence": ml_res.confidence,
            }
        )

    # Validate all benchmark reference fixes across full dataset
    vulnerable_with_fixes = [c for c in cases if c.is_vulnerable and c.fixed_code.strip()]
    validated_fixes = 0
    for c in vulnerable_with_fixes:
        val = validate_proposed_fix(c.fixed_code, target_cwe=c.cwe_id, language=c.language)
        if val["is_valid"]:
            validated_fixes += 1
    validated_fix_rate = round(validated_fixes / len(vulnerable_with_fixes), 4) if vulnerable_with_fixes else 0.0

    return {
        "dataset": {
            "name": metadata.get("name", "Lab Benchmark"),
            "selected_cwes": metadata.get("selected_cwes", list(TARGET_CWES)),
            "train_count": len(train_cases),
            "test_count": len(test_cases),
            "total_count": len(cases),
        },
        "approaches": {
            "sast_baseline": _compute_metrics_from_predictions(truths, sast_preds),
            "ml_tfidf": {
                **_compute_metrics_from_predictions(truths, ml_preds),
                "engine": clf.engine_name,
            },
            "hybrid_sast_ml": _compute_metrics_from_predictions(truths, hybrid_preds),
        },
        "fix_validation": {
            "total_patches_tested": len(vulnerable_with_fixes),
            "validated_patches": validated_fixes,
            "validated_fix_rate": validated_fix_rate,
        },
        "test_case_results": case_details,
        "limitations": (
            "Metrics reflect evaluation on the curated NIST SARD / Juliet Java / OWASP Benchmark lab test split "
            "for CWE-89, CWE-78, and CWE-79. Automated scanners and small-sample ML classifiers can miss novel "
            "dataflows or produce false positives; this tool does not perform an exhaustive security audit."
        ),
    }


def run_soutenance_demo() -> dict:
    """Run the end-to-end soutenance demonstration:
    1. Scan vulnerable lab mini-project (detects CWE-89 & CWE-78).
    2. Run safe pytest verification against vulnerable code (security tests fail).
    3. Apply demonstration fix in an isolated temp directory and re-scan (0 CWEs).
    4. Run safe pytest verification against fixed code (all tests pass).
    """
    lab_dir = ROOT_DIR / "samples" / "lab_mini_project"
    vuln_file = lab_dir / "vulnerable_service.py"
    fixed_file = lab_dir / "fixed_service.py"
    test_file = lab_dir / "test_service.py"

    temp_root = Path(tempfile.mkdtemp(prefix="securecode_soutenance_"))
    try:
        # Phase A: Vulnerable mini-project
        before_dir = temp_root / "before"
        before_src = before_dir / "src"
        before_src.mkdir(parents=True, exist_ok=True)
        shutil.copy2(vuln_file, before_src / "service_under_test.py")
        shutil.copy2(test_file, before_dir / "test_service.py")

        before_findings, _, _, _ = execute_security_scans(before_src, ["pattern_sast", "bandit"])
        before_cwes = sorted({f.cwe_id for f in before_findings if f.cwe_id})
        before_pytest = subprocess.run(
            [sys.executable, "-m", "pytest", "test_service.py", "-v"],
            cwd=str(before_dir),
            env={**__import__("os").environ, "PYTHONPATH": str(before_src)},
            capture_output=True,
            text=True,
            timeout=20,
        )

        # Phase B: Apply demonstration fix
        after_dir = temp_root / "after"
        after_src = after_dir / "src"
        after_src.mkdir(parents=True, exist_ok=True)
        shutil.copy2(fixed_file, after_src / "service_under_test.py")
        shutil.copy2(test_file, after_dir / "test_service.py")

        after_findings, _, _, _ = execute_security_scans(after_src, ["pattern_sast", "bandit"])
        after_cwes = sorted({f.cwe_id for f in after_findings if f.cwe_id})
        after_pytest = subprocess.run(
            [sys.executable, "-m", "pytest", "test_service.py", "-v"],
            cwd=str(after_dir),
            env={**__import__("os").environ, "PYTHONPATH": str(after_src)},
            capture_output=True,
            text=True,
            timeout=20,
        )

        return {
            "mini_project_name": "samples/lab_mini_project",
            "vulnerable_code": vuln_file.read_text(encoding="utf-8"),
            "fixed_code": fixed_file.read_text(encoding="utf-8"),
            "before_fix": {
                "detected_cwes": before_cwes,
                "findings_count": len(before_findings),
                "findings": [
                    {
                        "title": f.title,
                        "cwe_id": f.cwe_id,
                        "severity": f.severity,
                        "line_number": f.line_number,
                        "scanner": f.scanner_name,
                        "recommendation": f.recommendation,
                    }
                    for f in before_findings
                ],
                "pytest_exit_code": before_pytest.returncode,
                "pytest_passed": before_pytest.returncode == 0,
                "pytest_output": (before_pytest.stdout + "\n" + before_pytest.stderr).strip(),
            },
            "after_fix": {
                "detected_cwes": after_cwes,
                "findings_count": len(after_findings),
                "pytest_exit_code": after_pytest.returncode,
                "pytest_passed": after_pytest.returncode == 0,
                "pytest_output": (after_pytest.stdout + "\n" + after_pytest.stderr).strip(),
            },
        }
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)
