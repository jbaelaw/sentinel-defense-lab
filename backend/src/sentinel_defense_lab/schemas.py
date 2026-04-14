from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import AssessmentMode, AssetType, DefenseLayer, RunStatus, Severity


class LabTargetCreate(BaseModel):
    display_name: str = Field(min_length=3, max_length=120)
    endpoint: str = Field(min_length=3, max_length=255)
    allowlisted: bool = True
    connection_details: dict[str, Any] = Field(default_factory=dict)
    notes: str = ""

    @field_validator("display_name", "endpoint", "notes", mode="before")
    @classmethod
    def _strip_target_text(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class AssetCreate(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    asset_type: AssetType
    owner: str = Field(min_length=2, max_length=120)
    criticality: str = "medium"
    environment: str = "lab"
    summary: str = Field(min_length=10, max_length=1000)
    lab_target: LabTargetCreate

    @field_validator("name", "owner", "criticality", "environment", "summary", mode="before")
    @classmethod
    def _strip_asset_text(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("environment")
    @classmethod
    def _ensure_lab_environment(cls, value: str) -> str:
        if value.lower() != "lab":
            raise ValueError("Assets must remain scoped to a lab environment")
        return value


class LabTargetRead(BaseModel):
    id: str
    asset_id: str
    target_kind: AssetType
    display_name: str
    endpoint: str
    is_lab_environment: bool
    allowlisted: bool
    connection_details: dict[str, Any]
    notes: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AssetRead(BaseModel):
    id: str
    name: str
    asset_type: AssetType
    owner: str
    criticality: str
    environment: str
    summary: str
    created_at: datetime
    lab_targets: list[LabTargetRead]

    model_config = ConfigDict(from_attributes=True)


class AssessmentProfileRead(BaseModel):
    id: str
    name: str
    mode: AssessmentMode
    description: str
    max_parallel_agents: int
    control_frameworks: list[str]
    include_attack_simulation: bool
    include_layered_view: bool
    guidance: dict[str, Any]

    model_config = ConfigDict(from_attributes=True)


class RunCreate(BaseModel):
    asset_id: str
    lab_target_id: str | None = None
    profile_id: str
    requested_agents: int = Field(default=4, ge=1)
    operator_notes: str = ""

    @field_validator("operator_notes", mode="before")
    @classmethod
    def _strip_operator_notes(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class ControlMappingRead(BaseModel):
    framework: str
    control_id: str
    title: str
    description: str
    priority: str

    model_config = ConfigDict(from_attributes=True)


class EvidenceItemRead(BaseModel):
    id: str
    source_type: str
    title: str
    content: str
    content_type: str
    extra: dict[str, Any]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class FindingRead(BaseModel):
    id: str
    ordinal: int
    agent_role: str
    title: str
    description: str
    severity: Severity
    confidence: str
    layer: DefenseLayer
    affected_surface: str
    recommendation: str
    rationale: str
    evidence_items: list[EvidenceItemRead]
    control_mappings: list[ControlMappingRead]

    model_config = ConfigDict(from_attributes=True)


class DefensePlanRead(BaseModel):
    executive_summary: str
    markdown: str
    plan_json: dict[str, Any]

    model_config = ConfigDict(from_attributes=True)


class RunEventRead(BaseModel):
    position: int
    event_type: str
    actor: str
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class RunSummaryRead(BaseModel):
    id: str
    asset_id: str
    lab_target_id: str
    profile_id: str
    mode: AssessmentMode
    status: RunStatus
    requested_agents: int
    operator_notes: str
    summary: str
    overall_risk: str
    guardrail_status: str
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class RunDetailRead(RunSummaryRead):
    asset: AssetRead
    lab_target: LabTargetRead
    profile: AssessmentProfileRead
    findings: list[FindingRead]
    defense_plan: DefensePlanRead | None
    events: list[RunEventRead]


class DashboardMetric(BaseModel):
    label: str
    value: int
    trend: str


class RiskBucket(BaseModel):
    severity: str
    count: int


class DashboardResponse(BaseModel):
    metrics: list[DashboardMetric]
    recent_runs: list[RunSummaryRead]
    risk_distribution: list[RiskBucket]
    guardrails: dict[str, Any]


class ModeDescriptor(BaseModel):
    id: AssessmentMode
    title: str
    description: str
    safe_scope: str


class FrameworkDescriptor(BaseModel):
    id: str
    name: str
    short_name: str
    version: str
    description: str
    primary_use: str


class AgentRoleDescriptor(BaseModel):
    id: str
    title: str
    focus: str


class AgentStepRead(BaseModel):
    step_number: int
    action: str
    tool_name: str | None = None
    tool_input: dict[str, Any] | None = None
    tool_output: str | None = None
    content: str | None = None


class SettingsResponse(BaseModel):
    app_name: str
    app_version: str
    release_series: str
    safe_scope: str
    max_parallel_agents: int
    max_parallel_runs: int
    demo_reset_enabled: bool
    frontend_origins: list[str]
    blocked_patterns: list[str]
    supported_report_formats: list[str]
    llm_provider: str
    llm_model: str
    agent_max_steps: int
