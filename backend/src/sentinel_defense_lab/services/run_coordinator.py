from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session, joinedload, selectinload, sessionmaker

from ..agents.prompts import build_system_prompt
from ..agents.provider import LLMProvider, MockProvider, OpenAICompatibleProvider
from ..agents.runtime import AgentResult, AgentRunner, AgentStep
from ..agents.tools import ToolRegistry
from ..config import settings
from ..metadata import BLOCKED_ENDPOINT_PATTERNS
from ..models import (
    ControlMappingORM,
    DefenseLayer,
    DefensePlanORM,
    EvidenceItemORM,
    FindingORM,
    RunORM,
    RunStatus,
    Severity,
)
from .audit import AuditLedger
from .controls import controls_for_layer
from .reports import build_defense_plan_payload, build_markdown_report, overall_risk_for_findings

logger = logging.getLogger(__name__)

ROLE_ORDER = ["SiteAgent", "AppAgent", "DbAgent", "PolicyAgent"]
ROLE_TO_LAYER = {
    "SiteAgent": DefenseLayer.APPLICATION,
    "AppAgent": DefenseLayer.ENDPOINT,
    "DbAgent": DefenseLayer.DATABASE,
    "PolicyAgent": DefenseLayer.MONITORING,
}


class GuardrailViolation(RuntimeError):
    pass


@dataclass(frozen=True)
class DraftEvidence:
    source_type: str
    title: str
    content: str
    content_type: str = "text/plain"
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DraftFinding:
    agent_role: str
    title: str
    description: str
    severity: Severity
    confidence: str
    layer: DefenseLayer
    affected_surface: str
    recommendation: str
    rationale: str
    evidence: list[DraftEvidence]


def _step_to_dict(step: AgentStep) -> dict[str, Any]:
    result: dict[str, Any] = {
        "step_number": step.step_number,
        "action": step.action,
    }
    if step.tool_name is not None:
        result["tool_name"] = step.tool_name
    if step.tool_input is not None:
        result["tool_input"] = step.tool_input
    if step.tool_output is not None:
        result["tool_output"] = step.tool_output[:2000]
    if step.content is not None:
        result["content"] = step.content[:2000]
    return result


def _severity_from_str(value: str) -> Severity:
    try:
        return Severity(value)
    except ValueError:
        return Severity.MEDIUM


def _layer_from_str(value: str, fallback: DefenseLayer) -> DefenseLayer:
    try:
        return DefenseLayer(value)
    except ValueError:
        return fallback


class RunCoordinator:
    def __init__(self, session_factory: sessionmaker[Session], max_parallel_runs: int = 2) -> None:
        self._session_factory = session_factory
        self._executor = ThreadPoolExecutor(
            max_workers=max_parallel_runs, thread_name_prefix="sdl-run"
        )
        self._agent_pool = ThreadPoolExecutor(
            max_workers=settings.max_parallel_agents, thread_name_prefix="sdl-agent"
        )
        self._audit = AuditLedger()

    def shutdown(self) -> None:
        self._agent_pool.shutdown(wait=False, cancel_futures=True)
        self._executor.shutdown(wait=False, cancel_futures=True)

    def launch(self, run_id: str) -> None:
        self._executor.submit(self._execute_run, run_id)

    def run_inline(self, run_id: str) -> None:
        self._execute_run(run_id)

    def _execute_run(self, run_id: str) -> None:
        with self._session_factory() as session:
            started_at = datetime.now(UTC)
            transition = cast(
                CursorResult[Any],
                session.execute(
                    update(RunORM)
                    .where(RunORM.id == run_id, RunORM.status == RunStatus.QUEUED)
                    .values(status=RunStatus.RUNNING, started_at=started_at)
                ),
            )
            session.commit()
            if transition.rowcount != 1:
                return

            run = self._load_run(session, run_id)
            if run is None:
                return

            try:
                self._audit.append(
                    session,
                    run,
                    "run_started",
                    "RunCoordinator",
                    {
                        "mode": run.mode.value,
                        "requested_agents": run.requested_agents,
                        "control_frameworks": run.profile.control_frameworks,
                        "include_attack_simulation": run.profile.include_attack_simulation,
                        "include_layered_view": run.profile.include_layered_view,
                        "llm_provider": settings.llm_provider,
                    },
                )
                self._enforce_guardrails(session, run)
                self._audit.append(
                    session,
                    run,
                    "guardrails_passed",
                    "RunCoordinator",
                    {
                        "allowlisted": run.lab_target.allowlisted,
                        "is_lab_environment": run.lab_target.is_lab_environment,
                        "include_attack_simulation": run.profile.include_attack_simulation,
                    },
                )

                agent_roles = ROLE_ORDER[: min(run.requested_agents, len(ROLE_ORDER))]
                for role in agent_roles:
                    self._audit.append(
                        session,
                        run,
                        "agent_dispatched",
                        role,
                        {
                            "role": role,
                            "target": run.lab_target.display_name,
                            "asset_type": run.asset.asset_type.value,
                            "provider": settings.llm_provider,
                        },
                    )
                session.commit()

                draft_findings, agent_results = self._run_agents(run, agent_roles)

                for role in agent_roles:
                    result = agent_results[role]
                    highest = "low"
                    for f in result.findings:
                        if f.severity in {"critical", "high"}:
                            highest = f.severity
                            break
                        if f.severity == "medium":
                            highest = "medium"
                    self._audit.append(
                        session,
                        run,
                        "agent_completed",
                        role,
                        {
                            "finding_count": len(result.findings),
                            "highest_severity": highest,
                            "total_steps": result.total_steps,
                            "total_tokens": result.total_tokens,
                            "summary": result.summary,
                            "steps": [_step_to_dict(s) for s in result.steps],
                        },
                    )

                for ordinal, draft in enumerate(draft_findings, start=1):
                    finding = FindingORM(
                        run_id=run.id,
                        ordinal=ordinal,
                        agent_role=draft.agent_role,
                        title=draft.title,
                        description=draft.description,
                        severity=draft.severity,
                        confidence=draft.confidence,
                        layer=draft.layer,
                        affected_surface=draft.affected_surface,
                        recommendation=draft.recommendation,
                        rationale=draft.rationale,
                    )
                    session.add(finding)
                    session.flush()

                    for evidence in draft.evidence:
                        session.add(
                            EvidenceItemORM(
                                run_id=run.id,
                                finding_id=finding.id,
                                source_type=evidence.source_type,
                                title=evidence.title,
                                content=evidence.content,
                                content_type=evidence.content_type,
                                extra=evidence.extra,
                            )
                        )

                    for template in controls_for_layer(
                        draft.layer, run.profile.control_frameworks
                    ):
                        session.add(
                            ControlMappingORM(
                                finding_id=finding.id,
                                framework=template.framework,
                                control_id=template.control_id,
                                title=template.title,
                                description=template.description,
                                priority=template.priority,
                            )
                        )

                    self._audit.append(
                        session,
                        run,
                        "finding_recorded",
                        draft.agent_role,
                        {"title": draft.title, "severity": draft.severity.value},
                    )

                session.flush()
                session.refresh(run)
                refreshed_run = self._load_run(session, run.id)
                if refreshed_run is None:
                    return
                run = refreshed_run

                run.overall_risk = overall_risk_for_findings(run.findings)
                plan_payload = build_defense_plan_payload(run, run.findings)
                markdown = build_markdown_report(run, run.findings, plan_payload)
                plan = DefensePlanORM(
                    run_id=run.id,
                    executive_summary=plan_payload["executive_summary"],
                    markdown=markdown,
                    plan_json=plan_payload,
                )
                session.add(plan)

                run.summary = plan_payload["executive_summary"]
                run.status = RunStatus.COMPLETED
                run.guardrail_status = "passed"
                run.completed_at = datetime.now(UTC)
                self._audit.append(
                    session,
                    run,
                    "defense_plan_generated",
                    "ReportBuilder",
                    {"actions": len(plan_payload["actions"]), "overall_risk": run.overall_risk},
                )
                self._audit.append(
                    session,
                    run,
                    "run_completed",
                    "RunCoordinator",
                    {"finding_count": len(run.findings), "overall_risk": run.overall_risk},
                )
                session.commit()
            except GuardrailViolation as exc:
                run.status = RunStatus.BLOCKED
                run.guardrail_status = "blocked"
                run.summary = str(exc)
                run.completed_at = datetime.now(UTC)
                self._audit.append(
                    session,
                    run,
                    "run_blocked",
                    "GuardrailEngine",
                    {"reason": str(exc)},
                )
                session.commit()
            except Exception as exc:
                logger.exception("Run %s failed unexpectedly", run_id)
                run.status = RunStatus.FAILED
                run.guardrail_status = "error"
                run.summary = f"Run failed: {exc}"
                run.completed_at = datetime.now(UTC)
                self._audit.append(
                    session,
                    run,
                    "run_failed",
                    "RunCoordinator",
                    {"reason": str(exc)},
                )
                session.commit()

    def _load_run(self, session: Session, run_id: str) -> RunORM | None:
        return session.scalars(
            select(RunORM)
            .where(RunORM.id == run_id)
            .options(
                joinedload(RunORM.asset),
                joinedload(RunORM.lab_target),
                joinedload(RunORM.profile),
                selectinload(RunORM.findings).selectinload(FindingORM.evidence_items),
                selectinload(RunORM.findings).selectinload(FindingORM.control_mappings),
                selectinload(RunORM.events),
                joinedload(RunORM.defense_plan),
            )
        ).first()

    def _enforce_guardrails(self, session: Session, run: RunORM) -> None:
        target = run.lab_target
        connection = target.connection_details or {}
        session.flush()

        if not target.is_lab_environment:
            raise GuardrailViolation(
                "Runs are blocked unless the target is explicitly marked as a lab environment."
            )
        if not target.allowlisted:
            raise GuardrailViolation(
                "Runs are blocked unless the target is on the approved lab allowlist."
            )
        endpoint = target.endpoint.lower()
        if any(token in endpoint for token in BLOCKED_ENDPOINT_PATTERNS):
            raise GuardrailViolation(
                "Runs are blocked because the endpoint resembles a production destination."
            )
        if run.profile.include_attack_simulation and not connection.get("scenario_catalog"):
            raise GuardrailViolation(
                "AttackDefenseLabMode requires a scenario catalog and isolated lab fixture metadata."
            )

    def _build_target_context(self, run: RunORM) -> dict[str, Any]:
        return {
            "target": {
                "display_name": run.lab_target.display_name,
                "endpoint": run.lab_target.endpoint,
                "target_kind": run.lab_target.target_kind.value,
                "is_lab_environment": run.lab_target.is_lab_environment,
                "allowlisted": run.lab_target.allowlisted,
                "connection_details": run.lab_target.connection_details or {},
                "notes": run.lab_target.notes,
            }
        }

    def _run_agents(
        self, run: RunORM, agent_roles: list[str]
    ) -> tuple[list[DraftFinding], dict[str, AgentResult]]:
        target_context = self._build_target_context(run)
        initial_context = (
            f"Assess the {run.asset.asset_type.value} target "
            f"'{run.lab_target.display_name}' at endpoint '{run.lab_target.endpoint}'. "
            f"Mode: {run.mode.value}. "
            f"Asset: {run.asset.name} (owner: {run.asset.owner}, "
            f"criticality: {run.asset.criticality})."
        )

        def execute_agent(role: str) -> AgentResult:
            provider: LLMProvider
            if settings.llm_provider == "openai" and settings.llm_api_key:
                provider = OpenAICompatibleProvider(
                    base_url=settings.llm_base_url,
                    api_key=settings.llm_api_key,
                    model=settings.llm_model,
                )
            else:
                provider = MockProvider(role=role)

            tool_registry = ToolRegistry(context=dict(target_context))
            system_prompt = build_system_prompt(
                role=role,
                include_attack_simulation=run.profile.include_attack_simulation,
                include_layered_view=run.profile.include_layered_view,
            )
            runner = AgentRunner(
                provider=provider,
                tool_registry=tool_registry,
                role=role,
                system_prompt=system_prompt,
                max_steps=settings.agent_max_steps,
                temperature=settings.agent_temperature,
            )
            return runner.run(initial_context)

        futures = {role: self._agent_pool.submit(execute_agent, role) for role in agent_roles}

        agent_results: dict[str, AgentResult] = {}
        for role in agent_roles:
            agent_results[role] = futures[role].result()

        ordered: list[DraftFinding] = []
        for role in agent_roles:
            result = agent_results[role]
            fallback_layer = ROLE_TO_LAYER.get(role, DefenseLayer.APPLICATION)
            for finding in result.findings:
                ordered.append(
                    DraftFinding(
                        agent_role=role,
                        title=finding.title,
                        description=finding.description,
                        severity=_severity_from_str(finding.severity),
                        confidence=finding.confidence,
                        layer=_layer_from_str(finding.layer, fallback_layer),
                        affected_surface=finding.affected_surface,
                        recommendation=finding.recommendation,
                        rationale=finding.rationale,
                        evidence=[
                            DraftEvidence(
                                source_type="agent_analysis",
                                title=finding.evidence_title,
                                content=finding.evidence_content,
                            )
                        ],
                    )
                )

        return ordered, agent_results
