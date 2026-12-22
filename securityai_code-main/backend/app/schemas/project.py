from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    description: str = Field(default="", max_length=2000)
    programming_language: str = Field(default="Python", min_length=1, max_length=64)


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=150)
    description: Optional[str] = Field(None, max_length=2000)
    programming_language: Optional[str] = Field(None, min_length=1, max_length=64)


class ProjectOut(BaseModel):
    id: int
    name: str
    description: str
    programming_language: str
    owner_id: int
    created_at: datetime
    updated_at: datetime
    analyses_count: int = 0
    latest_analysis_status: Optional[str] = None
    total_vulnerabilities: int = 0

    model_config = {"from_attributes": True}


class ProjectListResponse(BaseModel):
    items: List[ProjectOut]
    total: int
    page: int
    page_size: int
