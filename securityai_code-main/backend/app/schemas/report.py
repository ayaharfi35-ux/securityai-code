from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel


class ReportOut(BaseModel):
    id: int
    analysis_id: int
    project_id: Optional[int] = None
    project_name: Optional[str] = None
    file_path: str
    format: str
    generated_at: datetime

    model_config = {"from_attributes": True}


class ReportListResponse(BaseModel):
    items: List[ReportOut]
    total: int
    page: int
    page_size: int
