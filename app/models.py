from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingCategory(str, Enum):
    SECRET = "secret"
    SAST = "sast"
    SCA = "sca"
    LLM_SECURITY = "llm_security"


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: FindingCategory
    file_path: str
    line: int = 1
    snippet: str = ""
    description: str
    owasp_ref: Optional[str] = None
    scanner: str = "builtin"
    is_false_positive: bool = False
    ai_analysis: Optional[str] = None
    suggested_patch: Optional[str] = None


class ScanReport(BaseModel):
    target_path: str
    files_scanned: int = 0
    findings: List[Finding] = Field(default_factory=list)
    summary: dict = Field(default_factory=dict)
