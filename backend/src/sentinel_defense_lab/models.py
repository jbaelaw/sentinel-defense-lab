from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return str(uuid4())


class AssetType(StrEnum):
    SITE = "site"
    PROGRAM = "program"
    DATABASE = "database"


class AssessmentMode(StrEnum):
    DEFENSE_PLANNER = "defense_planner"
    LAYERED_DEFENSE = "layered_defense"
    ATTACK_DEFENSE_LAB = "attack_defense_lab"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    FAILED = "failed"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DefenseLayer(StrEnum):
    PEOPLE = "people"
    ENDPOINT = "endpoint"
    APPLICATION = "application"
    NETWORK = "network"
    DATABASE = "database"
    SECRETS = "secrets"
    MONITORING = "monitoring"
    RESILIENCE = "resilience"


class AssetORM(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    asset_type: Mapped[AssetType] = mapped_column(
        Enum(AssetType, native_enum=False), nullable=False
    )
    owner: Mapped[str] = mapped_column(String(120), nullable=False)
    criticality: Mapped[str] = mapped_column(String(30), nullable=False, default="medium")
    environment: Mapped[str] = mapped_column(String(30), nullable=False, default="lab")
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    lab_targets: Mapped[list[LabTargetORM]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )
    runs: Mapped[list[RunORM]] = relationship(back_populates="asset")


class LabTargetORM(Base):
    __tablename__ = "lab_targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), nullable=False)
    target_kind: Mapped[AssetType] = mapped_column(
        Enum(AssetType, native_enum=False), nullable=False
    )
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    endpoint: Mapped[str] = mapped_column(String(255), nullable=False)
    is_lab_environment: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    allowlisted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    connection_details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    asset: Mapped[AssetORM] = relationship(back_populates="lab_targets")
    runs: Mapped[list[RunORM]] = relationship(back_populates="lab_target")


class AssessmentProfileORM(Base):
    __tablename__ = "assessment_profiles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    mode: Mapped[AssessmentMode] = mapped_column(
        Enum(AssessmentMode, native_enum=False), nullable=False
    )
    description: Mapped[str] = mapped_column(Text, nullable=False)
    max_parallel_agents: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    control_frameworks: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    include_attack_simulation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    include_layered_view: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    guidance: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    runs: Mapped[list[RunORM]] = relationship(back_populates="profile")


class RunORM(Base):
    __tablename__ = "runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), nullable=False)
    lab_target_id: Mapped[str] = mapped_column(ForeignKey("lab_targets.id"), nullable=False)
    profile_id: Mapped[str] = mapped_column(ForeignKey("assessment_profiles.id"), nullable=False)
    mode: Mapped[AssessmentMode] = mapped_column(
        Enum(AssessmentMode, native_enum=False), nullable=False
    )
    status: Mapped[RunStatus] = mapped_column(Enum(RunStatus, native_enum=False), nullable=False)
    requested_agents: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    operator_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    overall_risk: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    guardrail_status: Mapped[str] = mapped_column(String(40), nullable=False, default="pending")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    asset: Mapped[AssetORM] = relationship(back_populates="runs")
    lab_target: Mapped[LabTargetORM] = relationship(back_populates="runs")
    profile: Mapped[AssessmentProfileORM] = relationship(back_populates="runs")
    findings: Mapped[list[FindingORM]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    defense_plan: Mapped[DefensePlanORM | None] = relationship(
        back_populates="run", cascade="all, delete-orphan", uselist=False
    )
    events: Mapped[list[RunEventORM]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    evidence_items: Mapped[list[EvidenceItemORM]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class FindingORM(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), nullable=False)
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)
    agent_role: Mapped[str] = mapped_column(String(60), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity, native_enum=False), nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    layer: Mapped[DefenseLayer] = mapped_column(
        Enum(DefenseLayer, native_enum=False), nullable=False
    )
    affected_surface: Mapped[str] = mapped_column(String(80), nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    run: Mapped[RunORM] = relationship(back_populates="findings")
    evidence_items: Mapped[list[EvidenceItemORM]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    control_mappings: Mapped[list[ControlMappingORM]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )

    __table_args__ = (UniqueConstraint("run_id", "ordinal", name="uq_findings_run_ordinal"),)


class EvidenceItemORM(Base):
    __tablename__ = "evidence_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), nullable=False)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), nullable=False)
    source_type: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_type: Mapped[str] = mapped_column(String(40), nullable=False, default="text/plain")
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    run: Mapped[RunORM] = relationship(back_populates="evidence_items")
    finding: Mapped[FindingORM] = relationship(back_populates="evidence_items")


class ControlMappingORM(Base):
    __tablename__ = "control_mappings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), nullable=False)
    framework: Mapped[str] = mapped_column(String(40), nullable=False)
    control_id: Mapped[str] = mapped_column(String(60), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    priority: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")

    finding: Mapped[FindingORM] = relationship(back_populates="control_mappings")


class DefensePlanORM(Base):
    __tablename__ = "defense_plans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), nullable=False, unique=True)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    markdown: Mapped[str] = mapped_column(Text, nullable=False)
    plan_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    run: Mapped[RunORM] = relationship(back_populates="defense_plan")


class RunEventORM(Base):
    __tablename__ = "run_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    actor: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    run: Mapped[RunORM] = relationship(back_populates="events")

    __table_args__ = (UniqueConstraint("run_id", "position", name="uq_run_events_run_position"),)
