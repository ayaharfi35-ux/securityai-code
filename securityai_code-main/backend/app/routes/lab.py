from typing import Optional
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core.dependencies import get_current_user
from app.models.user import User
from app.services.ai_service import is_ollama_available
from app.services.dataset_service import load_benchmark_dataset
from app.services.lab_evaluation_service import (
    analyze_lab_snippet,
    evaluate_approaches,
    run_soutenance_demo,
    validate_proposed_fix,
)

router = APIRouter(prefix="/lab", tags=["Lab Assistant & Benchmark"])


class SnippetAnalysisRequest(BaseModel):
    code: str = Field(..., min_length=5, max_length=50000)
    language: Optional[str] = Field(default=None, description="java or python (auto-detected if omitted)")
    filename: Optional[str] = Field(default=None, max_length=255)


class ValidateFixRequest(BaseModel):
    fixed_code: str = Field(..., min_length=5, max_length=50000)
    target_cwe: Optional[str] = Field(default=None)
    language: str = Field(default="python")


@router.get("/status")
def lab_capabilities(current_user: User = Depends(get_current_user)) -> dict:
    """Report availability of local Ollama LLM, SAST baseline, and ML CWE classifier."""
    return {
        "ollama_available": is_ollama_available(),
        "sast_baseline_available": True,
        "ml_classifier_available": True,
    }


@router.post("/analyze-snippet")
def analyze_snippet_endpoint(
    payload: SnippetAnalysisRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Analyze a Java/Python lab snippet with Baseline SAST, ML CWE Classifier, and GenAI guidance."""
    return analyze_lab_snippet(
        code=payload.code,
        language=payload.language,
        filename=payload.filename,
    )


@router.post("/validate-fix")
def validate_fix_endpoint(
    payload: ValidateFixRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Validate a proposed security patch for syntax correctness and CWE elimination."""
    return validate_proposed_fix(
        fixed_code=payload.fixed_code,
        target_cwe=payload.target_cwe,
        language=payload.language,
    )


@router.get("/benchmark")
def get_benchmark_cases(current_user: User = Depends(get_current_user)) -> dict:
    """Return curated NIST SARD / Juliet Java / OWASP Benchmark lab cases."""
    metadata, cases = load_benchmark_dataset()
    return {
        "metadata": metadata,
        "cases": [
            {
                "id": c.id,
                "title": c.title,
                "source_dataset": c.source_dataset,
                "language": c.language,
                "cwe_id": c.cwe_id,
                "is_vulnerable": c.is_vulnerable,
                "split": c.split,
                "line_number": c.line_number,
                "code": c.code,
                "fixed_code": c.fixed_code,
            }
            for c in cases
        ],
    }


@router.get("/evaluate")
def evaluate_benchmark_endpoint(current_user: User = Depends(get_current_user)) -> dict:
    """Evaluate Baseline SAST vs TF-IDF ML Classifier vs Hybrid on the benchmark test split."""
    return evaluate_approaches()


@router.post("/soutenance-demo")
def soutenance_demo_endpoint(current_user: User = Depends(get_current_user)) -> dict:
    """Execute the end-to-end mini-project soutenance demonstration (2 CWEs -> Fix -> Passing Tests)."""
    return run_soutenance_demo()
