"""Pydantic schemas for request validation and responses."""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

SEVERITIES = ("critical", "high", "medium", "low", "info")


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=256)

    @field_validator("password")
    @classmethod
    def strong_password(cls, v: str) -> str:
        if not any(c.isdigit() for c in v) or not any(c.isalpha() for c in v):
            raise ValueError("password must contain letters and digits")
        return v


class UserLogin(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    role: str
    is_active: bool


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    client: str = Field(default="", max_length=128)
    description: str = Field(default="", max_length=4000)
    authorization_ref: str = Field(default="", max_length=256)
    authorized: bool = False


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    client: str
    description: str
    status: str
    authorization_ref: str
    authorized: bool
    owner_id: int
    created_at: datetime


class TargetCreate(BaseModel):
    kind: str = Field(pattern="^(domain|ip|cidr|url)$")
    value: str = Field(min_length=3, max_length=256)
    note: str = Field(default="", max_length=256)

    @field_validator("value")
    @classmethod
    def clean_value(cls, v: str) -> str:
        v = v.strip().lower().rstrip("/")
        forbidden = (";", "|", "&", "`", "$", "\n", "\r", "'", '"', "<", ">", "\\")
        if any(c in v for c in forbidden):
            raise ValueError("invalid characters in target value")
        return v


class TargetOut(TargetCreate):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int


class ScanRequest(BaseModel):
    project_id: int
    target: str = Field(min_length=3, max_length=256)
    options: dict = Field(default_factory=dict)


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    scan_id: int
    title: str
    severity: str
    cvss: float
    cve_ids: str
    description: str
    evidence: str
    recommendation: str


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    module: str
    target: str
    status: str
    summary: str
    result: dict
    error: str
    started_at: datetime
    finished_at: datetime | None
    findings: list[FindingOut] = []


class PasswordCheckRequest(BaseModel):
    passwords: list[str] = Field(max_length=1000)


class PasswordPolicyRequest(BaseModel):
    length: int = Field(default=16, ge=8, le=128)
    require_upper: bool = True
    require_digits: bool = True
    require_symbols: bool = True


class AssistantRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    context: str = Field(default="", max_length=8000)


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    user_id: int | None
    action: str
    detail: str
    target: str
    created_at: datetime
