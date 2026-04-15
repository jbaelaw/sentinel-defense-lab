from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

import httpx

logger = logging.getLogger(__name__)

ROLE_ANALYSIS_AREAS: dict[str, list[str]] = {
    "SiteAgent": ["admin_exposure", "browser_security", "scenario_catalog"],
    "AppAgent": ["supply_chain", "container_security", "secrets_handling"],
    "DbAgent": ["encryption_at_rest", "backup_recovery", "privilege_management"],
    "PolicyAgent": ["mfa_coverage", "logging", "break_glass"],
}

_ROLE_DEFAULT_LAYERS: dict[str, str] = {
    "SiteAgent": "application",
    "AppAgent": "endpoint",
    "DbAgent": "database",
    "PolicyAgent": "monitoring",
}

_AREA_TO_KEYS: dict[str, list[str]] = {
    "admin_exposure": ["admin_panel_exposed", "waf_enabled"],
    "browser_security": ["csp_enabled"],
    "scenario_catalog": ["scenario_catalog"],
    "supply_chain": ["sbom_present", "dependency_pinning"],
    "container_security": ["container_root_user"],
    "secrets_handling": ["secrets_scan"],
    "encryption_at_rest": ["at_rest_encryption"],
    "backup_recovery": ["backup_tested"],
    "privilege_management": ["privileged_role_count", "row_level_security"],
    "mfa_coverage": ["mfa_coverage"],
    "logging": ["logging_coverage"],
    "break_glass": ["break_glass_documented"],
}

_FINDING_TEMPLATES: dict[str, list[dict[str, Any]]] = {
    "SiteAgent": [
        {
            "key": "admin_panel_exposed",
            "check": lambda v: v is True,
            "title": "Administrative interface is exposed inside the lab path",
            "description": (
                "The lab target keeps an administrative surface reachable without an additional"
                " isolation boundary, which increases the blast radius of credential compromise."
            ),
            "severity": "high",
            "confidence": "high",
            "layer": "application",
            "affected_surface": "admin-interface",
            "recommendation": (
                "Move the administrative interface behind a dedicated access gateway"
                " with phishing-resistant MFA and network isolation."
            ),
            "rationale": (
                "Privileged surfaces should remain separated from the general"
                " application path even in mirrored environments."
            ),
        },
        {
            "key": "csp_enabled",
            "check": lambda v: v is False,
            "title": "Browser policy headers are missing",
            "description": (
                "The lab web target does not advertise a content security policy,"
                " which weakens protection against injected browser content."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "application",
            "affected_surface": "browser-session",
            "recommendation": (
                "Define and test a strict content security policy and complementary"
                " response headers before promoting the configuration."
            ),
            "rationale": (
                "Web control baselines are easier to validate in the lab"
                " than during emergency production changes."
            ),
        },
        {
            "key": "waf_enabled",
            "check": lambda v: v is False,
            "title": "Web application firewall is disabled",
            "description": (
                "No WAF layer is active for the lab target, leaving the application"
                " surface unfiltered during simulation exercises."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "network",
            "affected_surface": "web-perimeter",
            "recommendation": (
                "Enable a WAF in observation mode first, then tighten rules"
                " based on lab exercise telemetry."
            ),
            "rationale": "Perimeter controls should be validated in lab before production rollout.",
        },
    ],
    "AppAgent": [
        {
            "key": "sbom_present",
            "check": lambda v: v is False,
            "title": "Software inventory is incomplete",
            "description": (
                "The program target does not publish a current software bill of materials,"
                " reducing visibility into dependency drift."
            ),
            "severity": "high",
            "confidence": "high",
            "layer": "endpoint",
            "affected_surface": "build-pipeline",
            "recommendation": (
                "Generate and retain an SBOM for each build, then gate releases"
                " on dependency review for high-risk components."
            ),
            "rationale": (
                "Defensive planning is weaker when the runtime footprint"
                " cannot be tied back to a known bill of materials."
            ),
        },
        {
            "key": "container_root_user",
            "check": lambda v: v is True,
            "title": "Container workload still runs as root",
            "description": (
                "The program target retains root execution, which increases"
                " the impact of code execution and dependency compromise scenarios."
            ),
            "severity": "high",
            "confidence": "high",
            "layer": "endpoint",
            "affected_surface": "runtime-container",
            "recommendation": (
                "Drop root privileges, apply a read-only filesystem where possible,"
                " and bind the service account to the minimum required permissions."
            ),
            "rationale": "Least privilege at the runtime layer constrains both exploitability and exercise scope.",
        },
        {
            "key": "secrets_scan",
            "check": lambda v: v is False,
            "title": "Secrets scanning is not enforced",
            "description": (
                "No enforced secret scanning in the application pipeline,"
                " increasing the chance of credentials surviving into lab builds."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "secrets",
            "affected_surface": "source-and-build",
            "recommendation": (
                "Add pre-merge and release secrets scanning"
                " and fail builds when high-confidence secrets are detected."
            ),
            "rationale": "Secret hygiene should be established in the same path that produces the lab artifact.",
        },
        {
            "key": "dependency_pinning",
            "check": lambda v: v is not True,
            "title": "Dependencies are not pinned to exact versions",
            "description": (
                "Floating dependency ranges allow untested updates"
                " to enter lab builds without explicit review."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "endpoint",
            "affected_surface": "build-pipeline",
            "recommendation": (
                "Pin all dependencies to exact versions and use an automated"
                " update workflow with review gates."
            ),
            "rationale": "Reproducible builds are a prerequisite for trustworthy lab baselines.",
        },
    ],
    "DbAgent": [
        {
            "key": "at_rest_encryption",
            "check": lambda v: v is False,
            "title": "Database encryption at rest is not enabled",
            "description": (
                "The database target stores data that should remain encrypted"
                " to validate a realistic protection baseline."
            ),
            "severity": "high",
            "confidence": "high",
            "layer": "database",
            "affected_surface": "data-store",
            "recommendation": (
                "Enable encryption at rest for the database volume"
                " and document the key ownership and recovery process."
            ),
            "rationale": "Lab systems should model the storage protections expected in production-like environments.",
        },
        {
            "key": "backup_tested",
            "check": lambda v: v is False,
            "title": "Restore evidence is missing",
            "description": (
                "Backups exist but have not been recently restored in the lab,"
                " leaving recovery assumptions unvalidated."
            ),
            "severity": "high",
            "confidence": "high",
            "layer": "resilience",
            "affected_surface": "backup-and-restore",
            "recommendation": (
                "Schedule recurring restore exercises"
                " and attach recovery evidence to the platform runbook."
            ),
            "rationale": "A backup control is only defensible when recovery has been demonstrated.",
        },
        {
            "key": "privileged_role_count",
            "check": lambda v: isinstance(v, int) and v >= 4,
            "title": "Privileged database role count is above the lab baseline",
            "description": (
                "More privileged roles than the recommended lab baseline,"
                " widening the set of principals that must be monitored."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "database",
            "affected_surface": "privileged-roles",
            "recommendation": (
                "Reduce standing privileged roles, make elevation time-bound,"
                " and log every privilege grant in the audit trail."
            ),
            "rationale": "Privilege sprawl weakens both prevention and detective controls.",
        },
        {
            "key": "row_level_security",
            "check": lambda v: v is False,
            "title": "Row-level security is not configured",
            "description": (
                "The database does not enforce row-level security policies,"
                " allowing any authenticated role to access all rows in shared tables."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "database",
            "affected_surface": "data-access-control",
            "recommendation": (
                "Define row-level security policies for multi-tenant or sensitive tables"
                " and validate them in the lab before production promotion."
            ),
            "rationale": "Fine-grained data access controls reduce blast radius of compromised credentials.",
        },
    ],
    "PolicyAgent": [
        {
            "key": "mfa_coverage",
            "check": lambda v: v == "partial",
            "title": "Privileged access MFA coverage is only partial",
            "description": (
                "Only part of the privileged path is protected with MFA,"
                " leaving room for replay or credential abuse."
            ),
            "severity": "high",
            "confidence": "medium",
            "layer": "people",
            "affected_surface": "privileged-access",
            "recommendation": (
                "Require phishing-resistant MFA for all privileged access paths"
                " and rehearse the operator workflow before approving changes."
            ),
            "rationale": "Identity controls should be universal on the privileged path, not selective.",
        },
        {
            "key": "logging_coverage",
            "check": lambda v: v == "partial",
            "title": "Logging coverage should be hardened for cross-layer investigations",
            "description": (
                "Current logging coverage is not mapped to a consistent end-to-end"
                " detection story across control points."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "monitoring",
            "affected_surface": "cross-layer-telemetry",
            "recommendation": (
                "Normalize security events into one investigation trail"
                " and add ownership for alert review, escalation, and closure."
            ),
            "rationale": "Layered defense works only when investigators can pivot across the layers quickly.",
        },
        {
            "key": "break_glass_documented",
            "check": lambda v: v is False,
            "title": "Break-glass path is undocumented",
            "description": (
                "No documented emergency access path, making it harder"
                " to validate controlled recovery during simulation runs."
            ),
            "severity": "medium",
            "confidence": "medium",
            "layer": "resilience",
            "affected_surface": "emergency-access",
            "recommendation": (
                "Define, approve, and test a break-glass procedure"
                " with logging, approval, and after-action review requirements."
            ),
            "rationale": "Emergency access must be controlled enough to support recovery without becoming a standing backdoor.",
        },
    ],
}


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]

    def to_openai_dict(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


@dataclass
class ToolCall:
    call_id: str
    tool_name: str
    arguments: dict[str, Any]


@dataclass
class ChatMessage:
    role: str
    content: str | None = None
    tool_calls: list[ToolCall] | None = None
    tool_call_id: str | None = None
    name: str | None = None

    def to_openai_dict(self) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": self.role}
        if self.content is not None:
            msg["content"] = self.content
        if self.tool_calls:
            msg["tool_calls"] = [
                {
                    "id": tc.call_id,
                    "type": "function",
                    "function": {
                        "name": tc.tool_name,
                        "arguments": json.dumps(tc.arguments),
                    },
                }
                for tc in self.tool_calls
            ]
        if self.tool_call_id is not None:
            msg["tool_call_id"] = self.tool_call_id
        if self.name is not None:
            msg["name"] = self.name
        return msg


@dataclass
class ProviderResponse:
    content: str | None
    tool_calls: list[ToolCall]
    finish_reason: str
    usage: dict[str, int]


def _new_call_id() -> str:
    return f"call_{uuid4().hex[:24]}"


@runtime_checkable
class LLMProvider(Protocol):
    def chat_completion(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        temperature: float = 0.2,
    ) -> ProviderResponse: ...


class OpenAICompatibleProvider:
    def __init__(self, base_url: str, api_key: str, model: str) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._model = model
        self._client = httpx.Client(timeout=120.0)

    def chat_completion(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        temperature: float = 0.2,
    ) -> ProviderResponse:
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [m.to_openai_dict() for m in messages],
            "temperature": temperature,
        }
        if tools:
            payload["tools"] = [t.to_openai_dict() for t in tools]
            payload["tool_choice"] = "auto"

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }

        try:
            resp = self._client.post(
                f"{self._base_url}/v1/chat/completions",
                json=payload,
                headers=headers,
            )
            resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            body = exc.response.text[:500]
            raise RuntimeError(
                f"LLM provider returned {exc.response.status_code}: {body}"
            ) from exc
        except httpx.RequestError as exc:
            raise RuntimeError(
                f"LLM provider request failed: {exc}"
            ) from exc

        data = resp.json()
        return self._parse_response(data)

    @staticmethod
    def _parse_response(data: dict[str, Any]) -> ProviderResponse:
        choices = data.get("choices")
        if not choices:
            return ProviderResponse(
                content="Empty response from provider",
                tool_calls=[],
                finish_reason="stop",
                usage={"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            )
        choice = choices[0]
        message = choice.get("message", {})
        finish = choice.get("finish_reason", "stop")

        content = message.get("content")
        tool_calls: list[ToolCall] = []

        for raw_tc in message.get("tool_calls") or []:
            fn = raw_tc.get("function", {})
            args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(args) if isinstance(args, str) else args
            except (json.JSONDecodeError, TypeError):
                parsed_args = {}
            if not isinstance(parsed_args, dict):
                parsed_args = {}
            tool_calls.append(
                ToolCall(
                    call_id=raw_tc.get("id", _new_call_id()),
                    tool_name=fn.get("name", "unknown"),
                    arguments=parsed_args,
                )
            )

        usage = data.get("usage", {})

        return ProviderResponse(
            content=content,
            tool_calls=tool_calls,
            finish_reason="tool_calls" if tool_calls else finish,
            usage={
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "total_tokens": usage.get("total_tokens", 0),
            },
        )


class MockProvider:
    """Simulates a multi-step agentic conversation with tool calls.

    Follows the same flow a real LLM would: read profile -> analyze surfaces
    -> submit findings -> final summary.
    """

    def __init__(self, role: str) -> None:
        self._role = role
        self._total_tokens = 0

    def chat_completion(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        temperature: float = 0.2,
    ) -> ProviderResponse:
        step = self._determine_step(messages)

        if step == "read_profile":
            return self._step_read_profile()
        if step == "analyze":
            return self._step_analyze(messages)
        if step == "submit_findings":
            return self._step_submit_findings(messages)
        return self._step_final_summary(messages)

    def _determine_step(self, messages: list[ChatMessage]) -> str:
        tool_names_called: list[str] = []
        has_profile_result = False
        has_analysis_result = False
        has_finding_submission = False

        for msg in messages:
            if msg.tool_calls:
                for tc in msg.tool_calls:
                    tool_names_called.append(tc.tool_name)
            if msg.role == "tool" and msg.name == "read_target_profile":
                has_profile_result = True
            if msg.role == "tool" and msg.name == "analyze_security_surface":
                has_analysis_result = True
            if msg.role == "tool" and msg.name == "submit_finding":
                has_finding_submission = True

        if not has_profile_result:
            return "read_profile"
        if not has_analysis_result:
            return "analyze"
        if not has_finding_submission:
            return "submit_findings"
        return "final_summary"

    def _step_read_profile(self) -> ProviderResponse:
        self._total_tokens += 45
        return ProviderResponse(
            content=None,
            tool_calls=[
                ToolCall(
                    call_id=_new_call_id(),
                    tool_name="read_target_profile",
                    arguments={},
                )
            ],
            finish_reason="tool_calls",
            usage=self._usage(45),
        )

    def _step_analyze(self, messages: list[ChatMessage]) -> ProviderResponse:
        profile_data = self._extract_tool_result(messages, "read_target_profile")
        connection_details = self._parse_connection_details(profile_data)

        areas = ROLE_ANALYSIS_AREAS.get(self._role, ["admin_exposure"])
        relevant_areas: list[str] = []
        for area in areas:
            related_keys = _AREA_TO_KEYS.get(area, [])
            if any(k in connection_details for k in related_keys):
                relevant_areas.append(area)

        if not relevant_areas:
            relevant_areas = areas[:1]

        calls = [
            ToolCall(
                call_id=_new_call_id(),
                tool_name="analyze_security_surface",
                arguments={"area": area},
            )
            for area in relevant_areas
        ]
        tokens = 60 + 15 * len(calls)
        self._total_tokens += tokens
        return ProviderResponse(
            content=None,
            tool_calls=calls,
            finish_reason="tool_calls",
            usage=self._usage(tokens),
        )

    def _step_submit_findings(self, messages: list[ChatMessage]) -> ProviderResponse:
        profile_data = self._extract_tool_result(messages, "read_target_profile")
        connection_details = self._parse_connection_details(profile_data)
        system_prompt = self._extract_system_prompt(messages)

        templates = _FINDING_TEMPLATES.get(self._role, [])
        calls: list[ToolCall] = []

        for tmpl in templates:
            value = connection_details.get(tmpl["key"])
            if value is not None and tmpl["check"](value):
                calls.append(
                    ToolCall(
                        call_id=_new_call_id(),
                        tool_name="submit_finding",
                        arguments={
                            "title": tmpl["title"],
                            "description": tmpl["description"],
                            "severity": tmpl["severity"],
                            "confidence": tmpl["confidence"],
                            "layer": tmpl["layer"],
                            "affected_surface": tmpl["affected_surface"],
                            "recommendation": tmpl["recommendation"],
                            "rationale": tmpl["rationale"],
                            "evidence_title": f"{tmpl['key']} check",
                            "evidence_content": f"{tmpl['key']}={value}",
                        },
                    )
                )

        has_attack_sim = "attack simulation" in system_prompt.lower()
        has_layered = "layered defense mode" in system_prompt.lower()

        if has_attack_sim:
            if self._role == "SiteAgent":
                calls.append(
                    ToolCall(
                        call_id=_new_call_id(),
                        tool_name="submit_finding",
                        arguments={
                            "title": "Credential abuse scenario needs stronger detection hooks",
                            "description": (
                                "The lab scenario catalog includes credential abuse paths, but the"
                                " target metadata does not indicate dedicated web-tier detection for"
                                " abnormal privilege escalation attempts."
                            ),
                            "severity": "high",
                            "confidence": "medium",
                            "layer": "monitoring",
                            "affected_surface": "web-detection",
                            "recommendation": (
                                "Add web-tier detections for privileged session creation,"
                                " authentication anomalies, and admin path access bursts"
                                " during lab exercises."
                            ),
                            "rationale": (
                                "Attack-defense exercises should validate both the defensive"
                                " control and the telemetry proving it worked."
                            ),
                            "evidence_title": "scenario_catalog",
                            "evidence_content": str(
                                connection_details.get("scenario_catalog", [])
                            ),
                        },
                    )
                )
            if self._role == "PolicyAgent":
                calls.append(
                    ToolCall(
                        call_id=_new_call_id(),
                        tool_name="submit_finding",
                        arguments={
                            "title": (
                                "Scenario-to-response coverage needs an explicit drill record"
                            ),
                            "description": (
                                "The active scenario catalog should map every simulated step"
                                " to a named detection, escalation, and recovery owner."
                            ),
                            "severity": "medium",
                            "confidence": "medium",
                            "layer": "monitoring",
                            "affected_surface": "scenario-response-map",
                            "recommendation": (
                                "Document detection, escalation, and recovery checkpoints"
                                " for every approved lab scenario and review them"
                                " after each exercise."
                            ),
                            "rationale": (
                                "Attack-defense exercises should validate operational"
                                " coordination as well as preventive controls."
                            ),
                            "evidence_title": "scenario_catalog",
                            "evidence_content": str(
                                connection_details.get("scenario_catalog", [])
                            ),
                        },
                    )
                )

        if has_layered:
            default_layer = _ROLE_DEFAULT_LAYERS.get(self._role, "application")
            calls.append(
                ToolCall(
                    call_id=_new_call_id(),
                    tool_name="submit_finding",
                    arguments={
                        "title": f"{self._role} recommends an explicit layer owner map",
                        "description": (
                            "LayeredDefenseMode benefits from named owners for preventive,"
                            " detective, and recovery controls across every active layer."
                        ),
                        "severity": "low",
                        "confidence": "medium",
                        "layer": default_layer,
                        "affected_surface": "owner-mapping",
                        "recommendation": (
                            "Assign a named owner and review cadence to each active"
                            " defense layer in the run output."
                        ),
                        "rationale": (
                            "Defense-in-depth fails when controls exist without"
                            " an accountable owner."
                        ),
                        "evidence_title": "Layered defense mode",
                        "evidence_content": "include_layered_view=True",
                    },
                )
            )

        if not calls:
            calls.append(
                ToolCall(
                    call_id=_new_call_id(),
                    tool_name="submit_finding",
                    arguments={
                        "title": f"{self._role} validated the current lab baseline",
                        "description": (
                            "No priority gaps were inferred from the current"
                            " fixture metadata. Controls should still be periodically revalidated."
                        ),
                        "severity": "low",
                        "confidence": "low",
                        "layer": _ROLE_DEFAULT_LAYERS.get(self._role, "application"),
                        "affected_surface": "baseline",
                        "recommendation": (
                            "Retain the current baseline and schedule the next"
                            " validation cycle with refreshed fixture metadata."
                        ),
                        "rationale": (
                            "A clean simulation should still produce a tracked"
                            " validation record."
                        ),
                        "evidence_title": "Validation scope",
                        "evidence_content": f"evaluated_keys={sorted(connection_details.keys())}",
                    },
                )
            )

        tokens = 80 + 40 * len(calls)
        self._total_tokens += tokens
        return ProviderResponse(
            content=None,
            tool_calls=calls,
            finish_reason="tool_calls",
            usage=self._usage(tokens),
        )

    def _step_final_summary(self, messages: list[ChatMessage]) -> ProviderResponse:
        finding_count = sum(
            1
            for m in messages
            if m.role == "tool" and m.name == "submit_finding"
        )
        self._total_tokens += 90
        return ProviderResponse(
            content=(
                f"Assessment complete. {self._role} submitted {finding_count}"
                f" finding(s) after analyzing the target profile and relevant"
                f" security surfaces. Review the findings for prioritized"
                f" remediation guidance."
            ),
            tool_calls=[],
            finish_reason="stop",
            usage=self._usage(90),
        )

    @staticmethod
    def _extract_system_prompt(messages: list[ChatMessage]) -> str:
        for msg in messages:
            if msg.role == "system" and msg.content:
                return msg.content
        return ""

    @staticmethod
    def _extract_tool_result(messages: list[ChatMessage], tool_name: str) -> str:
        for msg in messages:
            if msg.role == "tool" and msg.name == tool_name and msg.content:
                return msg.content
        return "{}"

    @staticmethod
    def _parse_connection_details(profile_json: str) -> dict[str, Any]:
        try:
            data = json.loads(profile_json)
        except (json.JSONDecodeError, TypeError):
            return {}
        if isinstance(data, dict):
            result = data.get("connection_details", data)
            return result if isinstance(result, dict) else {}
        return {}

    def _usage(self, tokens: int) -> dict[str, int]:
        return {
            "prompt_tokens": tokens // 2,
            "completion_tokens": tokens - tokens // 2,
            "total_tokens": tokens,
        }
