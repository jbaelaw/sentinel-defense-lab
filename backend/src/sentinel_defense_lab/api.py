from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload, selectinload

from .config import settings
from .database import get_session
from .metadata import (
    AGENT_ROLE_CATALOG,
    APP_AUTHOR,
    APP_NAME,
    APP_VERSION,
    BLOCKED_ENDPOINT_PATTERNS,
    CONTROL_FRAMEWORKS,
    RELEASE_SERIES,
    SAFE_SCOPE,
    SUPPORTED_REPORT_FORMATS,
)
from .models import (
    AssessmentMode,
    AssessmentProfileORM,
    AssetORM,
    FindingORM,
    LabTargetORM,
    RunORM,
    RunStatus,
    Severity,
)
from .schemas import (
    AgentRoleDescriptor,
    AssessmentProfileRead,
    AssetCreate,
    AssetRead,
    DashboardResponse,
    FrameworkDescriptor,
    ModeDescriptor,
    RunCreate,
    RunDetailRead,
    RunSummaryRead,
    SettingsResponse,
)
from .services.audit import AuditLedger
from .services.reports import build_pdf_report
from .services.run_coordinator import RunCoordinator
from .services.seed import seed_demo_data


def create_router(run_coordinator: RunCoordinator) -> APIRouter:
    router = APIRouter(prefix="/api")
    audit = AuditLedger()
    local_hosts = {"127.0.0.1", "::1", "localhost", "testclient"}

    def build_download_filename(asset_name: str) -> str:
        filename = re.sub(r"[^a-z0-9._-]+", "-", asset_name.lower()).strip("-")
        return filename or "sentinel-defense-lab-report"

    def ensure_demo_reset_allowed(request: Request) -> None:
        if not settings.allow_demo_reset:
            raise HTTPException(status_code=403, detail="Demo reset is disabled")
        if settings.environment != "development":
            raise HTTPException(status_code=403, detail="Demo reset is only available in development")
        if settings.demo_reset_local_only:
            client_host = request.client.host if request.client is not None else None
            if client_host not in local_hosts:
                raise HTTPException(status_code=403, detail="Demo reset is limited to local requests")

    def load_run_detail(session: Session, run_id: str) -> RunORM:
        run = session.scalars(
            select(RunORM)
            .where(RunORM.id == run_id)
            .options(
                joinedload(RunORM.asset).selectinload(AssetORM.lab_targets),
                joinedload(RunORM.lab_target),
                joinedload(RunORM.profile),
                selectinload(RunORM.findings).selectinload(FindingORM.evidence_items),
                selectinload(RunORM.findings).selectinload(FindingORM.control_mappings),
                selectinload(RunORM.events),
                joinedload(RunORM.defense_plan),
            )
        ).first()
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        return run

    def serialize_asset(asset: AssetORM) -> dict[str, Any]:
        return {
            "id": asset.id,
            "name": asset.name,
            "asset_type": asset.asset_type,
            "owner": asset.owner,
            "criticality": asset.criticality,
            "environment": asset.environment,
            "summary": asset.summary,
            "created_at": asset.created_at,
            "lab_targets": [
                {
                    "id": target.id,
                    "asset_id": target.asset_id,
                    "target_kind": target.target_kind,
                    "display_name": target.display_name,
                    "endpoint": target.endpoint,
                    "is_lab_environment": target.is_lab_environment,
                    "allowlisted": target.allowlisted,
                    "connection_details": target.connection_details,
                    "notes": target.notes,
                    "created_at": target.created_at,
                }
                for target in asset.lab_targets
            ],
        }

    def serialize_profile(profile: AssessmentProfileORM) -> dict[str, Any]:
        return {
            "id": profile.id,
            "name": profile.name,
            "mode": profile.mode,
            "description": profile.description,
            "max_parallel_agents": profile.max_parallel_agents,
            "control_frameworks": profile.control_frameworks,
            "include_attack_simulation": profile.include_attack_simulation,
            "include_layered_view": profile.include_layered_view,
            "guidance": profile.guidance,
        }

    def serialize_run_summary(run: RunORM) -> dict[str, Any]:
        return {
            "id": run.id,
            "asset_id": run.asset_id,
            "lab_target_id": run.lab_target_id,
            "profile_id": run.profile_id,
            "mode": run.mode,
            "status": run.status,
            "requested_agents": run.requested_agents,
            "operator_notes": run.operator_notes,
            "summary": run.summary,
            "overall_risk": run.overall_risk,
            "guardrail_status": run.guardrail_status,
            "created_at": run.created_at,
            "started_at": run.started_at,
            "completed_at": run.completed_at,
        }

    def serialize_run_detail(run: RunORM) -> dict[str, Any]:
        findings = sorted(run.findings, key=lambda item: item.ordinal)
        events = sorted(run.events, key=lambda item: item.position)
        return {
            **serialize_run_summary(run),
            "asset": serialize_asset(run.asset),
            "lab_target": {
                "id": run.lab_target.id,
                "asset_id": run.lab_target.asset_id,
                "target_kind": run.lab_target.target_kind,
                "display_name": run.lab_target.display_name,
                "endpoint": run.lab_target.endpoint,
                "is_lab_environment": run.lab_target.is_lab_environment,
                "allowlisted": run.lab_target.allowlisted,
                "connection_details": run.lab_target.connection_details,
                "notes": run.lab_target.notes,
                "created_at": run.lab_target.created_at,
            },
            "profile": serialize_profile(run.profile),
            "findings": [
                {
                    "id": finding.id,
                    "ordinal": finding.ordinal,
                    "agent_role": finding.agent_role,
                    "title": finding.title,
                    "description": finding.description,
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "layer": finding.layer,
                    "affected_surface": finding.affected_surface,
                    "recommendation": finding.recommendation,
                    "rationale": finding.rationale,
                    "evidence_items": [
                        {
                            "id": evidence.id,
                            "source_type": evidence.source_type,
                            "title": evidence.title,
                            "content": evidence.content,
                            "content_type": evidence.content_type,
                            "extra": evidence.extra,
                            "created_at": evidence.created_at,
                        }
                        for evidence in finding.evidence_items
                    ],
                    "control_mappings": [
                        {
                            "framework": control.framework,
                            "control_id": control.control_id,
                            "title": control.title,
                            "description": control.description,
                            "priority": control.priority,
                        }
                        for control in finding.control_mappings
                    ],
                }
                for finding in findings
            ],
            "defense_plan": None
            if run.defense_plan is None
            else {
                "executive_summary": run.defense_plan.executive_summary,
                "markdown": run.defense_plan.markdown,
                "plan_json": run.defense_plan.plan_json,
            },
            "events": [
                {
                    "position": event.position,
                    "event_type": event.event_type,
                    "actor": event.actor,
                    "payload": event.payload,
                    "prev_hash": event.prev_hash,
                    "event_hash": event.event_hash,
                    "created_at": event.created_at,
                }
                for event in events
            ],
        }

    @router.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": APP_NAME,
            "version": APP_VERSION,
            "release_series": RELEASE_SERIES,
            "author": APP_AUTHOR,
            "scope": SAFE_SCOPE,
            "max_parallel_agents": settings.max_parallel_agents,
        }

    @router.get("/version")
    def version() -> dict[str, Any]:
        return {
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "release_series": RELEASE_SERIES,
            "safe_scope": SAFE_SCOPE,
        }

    @router.get("/dashboard", response_model=DashboardResponse)
    def dashboard(session: Session = Depends(get_session)) -> dict[str, Any]:
        recent_runs = session.scalars(
            select(RunORM).order_by(RunORM.created_at.desc()).limit(5)
        ).all()

        risk_counts = {
            severity.value: session.scalar(
                select(func.count(FindingORM.id)).where(FindingORM.severity == severity)
            )
            or 0
            for severity in Severity
        }
        active_runs = (
            session.scalar(
                select(func.count(RunORM.id)).where(
                    RunORM.status.in_([RunStatus.QUEUED, RunStatus.RUNNING])
                )
            )
            or 0
        )

        return {
            "metrics": [
                {
                    "label": "Assets",
                    "value": session.scalar(select(func.count(AssetORM.id))) or 0,
                    "trend": "stable",
                },
                {
                    "label": "Profiles",
                    "value": session.scalar(select(func.count(AssessmentProfileORM.id))) or 0,
                    "trend": "stable",
                },
                {"label": "Active runs", "value": active_runs, "trend": "watch"},
                {
                    "label": "High-risk findings",
                    "value": risk_counts["high"] + risk_counts["critical"],
                    "trend": "prioritize",
                },
            ],
            "recent_runs": [serialize_run_summary(run) for run in recent_runs],
            "risk_distribution": [
                {"severity": severity, "count": count} for severity, count in risk_counts.items()
            ],
            "guardrails": {
                "lab_only": True,
                "blocked_patterns": list(BLOCKED_ENDPOINT_PATTERNS),
                "max_parallel_agents": settings.max_parallel_agents,
            },
        }

    @router.get("/settings", response_model=SettingsResponse)
    def get_settings() -> dict[str, Any]:
        return {
            "app_name": settings.app_name,
            "app_version": APP_VERSION,
            "release_series": RELEASE_SERIES,
            "safe_scope": SAFE_SCOPE,
            "max_parallel_agents": settings.max_parallel_agents,
            "max_parallel_runs": settings.max_parallel_runs,
            "demo_reset_enabled": settings.allow_demo_reset
            and settings.environment == "development",
            "frontend_origins": settings.frontend_origin,
            "blocked_patterns": list(BLOCKED_ENDPOINT_PATTERNS),
            "supported_report_formats": list(SUPPORTED_REPORT_FORMATS),
            "llm_provider": settings.llm_provider,
            "llm_model": settings.llm_model,
            "agent_max_steps": settings.agent_max_steps,
        }

    @router.get("/catalog/modes", response_model=list[ModeDescriptor])
    def mode_catalog() -> list[dict[str, Any]]:
        return [
            {
                "id": AssessmentMode.DEFENSE_PLANNER,
                "title": "Defense Planner",
                "description": "Prioritized baseline hardening plan across identity, network, secrets, logging, and recovery.",
                "safe_scope": "lab_only",
            },
            {
                "id": AssessmentMode.LAYERED_DEFENSE,
                "title": "Layered Defense",
                "description": "Reframes findings across people, endpoint, application, network, database, secrets, monitoring, and resilience layers.",
                "safe_scope": "lab_only",
            },
            {
                "id": AssessmentMode.ATTACK_DEFENSE_LAB,
                "title": "Attack-Defense Lab",
                "description": "Runs scenario-driven lab simulations and maps every step to detection, blocking, and recovery controls.",
                "safe_scope": "lab_only_simulation",
            },
        ]

    @router.get("/catalog/frameworks", response_model=list[FrameworkDescriptor])
    def framework_catalog() -> list[dict[str, Any]]:
        return list(CONTROL_FRAMEWORKS)

    @router.get("/catalog/agent-roles", response_model=list[AgentRoleDescriptor])
    def agent_role_catalog() -> list[dict[str, Any]]:
        return list(AGENT_ROLE_CATALOG)

    @router.get("/assets", response_model=list[AssetRead])
    def list_assets(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
        assets = session.scalars(
            select(AssetORM)
            .options(selectinload(AssetORM.lab_targets))
            .order_by(AssetORM.created_at.desc())
        ).all()
        return [serialize_asset(asset) for asset in assets]

    @router.post("/assets", response_model=AssetRead, status_code=status.HTTP_201_CREATED)
    def create_asset(
        payload: AssetCreate, session: Session = Depends(get_session)
    ) -> dict[str, Any]:
        asset = AssetORM(
            name=payload.name,
            asset_type=payload.asset_type,
            owner=payload.owner,
            criticality=payload.criticality,
            environment=payload.environment,
            summary=payload.summary,
        )
        target = LabTargetORM(
            asset=asset,
            target_kind=payload.asset_type,
            display_name=payload.lab_target.display_name,
            endpoint=payload.lab_target.endpoint,
            allowlisted=payload.lab_target.allowlisted,
            is_lab_environment=True,
            connection_details=payload.lab_target.connection_details,
            notes=payload.lab_target.notes,
        )
        asset.lab_targets = [target]
        session.add(asset)
        session.commit()
        session.refresh(asset)
        return serialize_asset(asset)

    @router.get("/profiles", response_model=list[AssessmentProfileRead])
    def list_profiles(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
        profiles = session.scalars(
            select(AssessmentProfileORM).order_by(AssessmentProfileORM.name.asc())
        ).all()
        return [serialize_profile(profile) for profile in profiles]

    @router.get("/runs", response_model=list[RunSummaryRead])
    def list_runs(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
        runs = session.scalars(select(RunORM).order_by(RunORM.created_at.desc())).all()
        return [serialize_run_summary(run) for run in runs]

    @router.get("/runs/{run_id}", response_model=RunDetailRead)
    def get_run(run_id: str, session: Session = Depends(get_session)) -> dict[str, Any]:
        run = load_run_detail(session, run_id)
        return serialize_run_detail(run)

    @router.post("/runs", response_model=RunSummaryRead, status_code=status.HTTP_202_ACCEPTED)
    def create_run(payload: RunCreate, session: Session = Depends(get_session)) -> dict[str, Any]:
        asset = session.get(AssetORM, payload.asset_id)
        profile = session.get(AssessmentProfileORM, payload.profile_id)
        if asset is None or profile is None:
            raise HTTPException(status_code=404, detail="Asset or profile not found")

        target = session.get(LabTargetORM, payload.lab_target_id) if payload.lab_target_id else None
        if target is not None and target.asset_id != asset.id:
            raise HTTPException(
                status_code=400,
                detail="Selected lab target does not belong to the selected asset",
            )
        if target is None:
            target = session.scalars(
                select(LabTargetORM)
                .where(LabTargetORM.asset_id == asset.id)
                .order_by(LabTargetORM.created_at.asc())
            ).first()
        if target is None:
            raise HTTPException(status_code=400, detail="Selected asset has no lab target")

        requested_agents = min(
            payload.requested_agents, profile.max_parallel_agents, settings.max_parallel_agents
        )
        run = RunORM(
            asset_id=asset.id,
            lab_target_id=target.id,
            profile_id=profile.id,
            mode=profile.mode,
            status=RunStatus.QUEUED,
            requested_agents=requested_agents,
            operator_notes=payload.operator_notes,
            summary="Run queued for execution.",
            overall_risk="medium",
            guardrail_status="pending",
        )
        session.add(run)
        try:
            session.flush()
        except IntegrityError as exc:
            session.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Integrity constraint violated: {exc}",
            ) from exc
        audit.append(
            session,
            run,
            "run_requested",
            "operator",
            {
                "profile": profile.name,
                "mode": profile.mode.value,
                "requested_agents": requested_agents,
            },
        )
        session.commit()
        run_coordinator.launch(run.id)
        session.refresh(run)
        return serialize_run_summary(run)

    @router.get("/runs/{run_id}/report")
    def download_report(
        run_id: str,
        format: str = "markdown",
        session: Session = Depends(get_session),
    ) -> Response:
        run = load_run_detail(session, run_id)
        if run.defense_plan is None:
            raise HTTPException(status_code=409, detail="Run report is not ready yet")

        if format == "markdown":
            return PlainTextResponse(run.defense_plan.markdown, media_type="text/markdown")
        if format == "json":
            payload = {
                "run": serialize_run_summary(run),
                "asset": serialize_asset(run.asset),
                "profile": serialize_profile(run.profile),
                "findings": serialize_run_detail(run)["findings"],
                "plan": run.defense_plan.plan_json,
            }
            return JSONResponse(jsonable_encoder(payload))
        if format == "pdf":
            pdf_bytes = build_pdf_report(
                run.defense_plan.markdown, f"Sentinel Defense Lab - {run.asset.name}"
            )
            filename = build_download_filename(run.asset.name)
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}-report.pdf"'
                },
            )

        raise HTTPException(status_code=400, detail="Unsupported report format")

    @router.post("/demo/reset")
    def reset_demo(
        request: Request, session: Session = Depends(get_session)
    ) -> dict[str, str]:
        ensure_demo_reset_allowed(request)
        seed_demo_data(session, force_reset=True)
        return {"status": "reset"}

    return router
