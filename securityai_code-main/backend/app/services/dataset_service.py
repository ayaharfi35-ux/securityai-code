import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from app.core.config import ROOT_DIR

DEFAULT_DATASET_PATH = ROOT_DIR / "ai-engine" / "datasets" / "lab_benchmark.json"


@dataclass
class BenchmarkCase:
    id: str
    title: str
    source_dataset: str
    language: str
    cwe_id: str
    is_vulnerable: bool
    split: str
    line_number: int
    code: str
    fixed_code: str = ""


def load_benchmark_dataset(dataset_path: Optional[Path] = None) -> tuple[dict, list[BenchmarkCase]]:
    """Load the curated NIST SARD / Juliet Java / OWASP Benchmark lab dataset."""
    path = dataset_path or DEFAULT_DATASET_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    metadata = raw.get("metadata", {})
    cases = [
        BenchmarkCase(
            id=item["id"],
            title=item["title"],
            source_dataset=item["source_dataset"],
            language=item["language"].lower(),
            cwe_id=item["cwe_id"].upper(),
            is_vulnerable=bool(item["is_vulnerable"]),
            split=item.get("split", "train"),
            line_number=int(item.get("line_number", 1)),
            code=item["code"],
            fixed_code=item.get("fixed_code", ""),
        )
        for item in raw.get("cases", [])
    ]
    return metadata, cases
