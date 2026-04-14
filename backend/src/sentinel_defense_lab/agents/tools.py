from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .provider import ToolCall, ToolSpec

logger = logging.getLogger(__name__)

AREA_KEY_MAP: dict[str, list[str]] = {
    "admin_exposure": ["admin_panel_exposed", "waf_enabled"],
    "encryption_at_rest": ["at_rest_encryption"],
    "mfa_coverage": ["mfa_coverage"],
    "container_security": ["container_root_user"],
    "secrets_handling": ["secrets_scan"],
    "backup_recovery": ["backup_tested"],
    "logging": ["logging_coverage"],
    "privilege_management": ["privileged_role_count", "row_level_security"],
    "browser_security": ["csp_enabled"],
    "supply_chain": ["sbom_present", "dependency_pinning"],
    "break_glass": ["break_glass_documented"],
    "scenario_catalog": ["scenario_catalog"],
}


@dataclass
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False


@dataclass
class _RegisteredTool:
    spec: ToolSpec
    handler: Callable[..., str]


class ToolRegistry:
    def __init__(self, context: dict[str, Any] | None = None) -> None:
        self.context: dict[str, Any] = context or {}
        self._tools: dict[str, _RegisteredTool] = {}
        self._finding_counter: int = 0
        self._register_builtins()

    @property
    def specs(self) -> list[ToolSpec]:
        return [t.spec for t in self._tools.values()]

    def execute(self, call: ToolCall) -> ToolResult:
        registered = self._tools.get(call.tool_name)
        if registered is None:
            return ToolResult(
                call_id=call.call_id,
                content=f"Unknown tool: {call.tool_name}",
                is_error=True,
            )
        try:
            result_content = registered.handler(**call.arguments)
            return ToolResult(call_id=call.call_id, content=result_content)
        except TypeError as exc:
            return ToolResult(
                call_id=call.call_id,
                content=f"Invalid arguments for {call.tool_name}: {exc}",
                is_error=True,
            )
        except Exception as exc:
            logger.exception("Tool %s execution failed", call.tool_name)
            return ToolResult(
                call_id=call.call_id,
                content=f"Tool execution error: {exc}",
                is_error=True,
            )

    def register(
        self,
        name: str,
        description: str,
        parameters: dict[str, Any],
        handler: Callable[..., str],
    ) -> None:
        self._tools[name] = _RegisteredTool(
            spec=ToolSpec(name=name, description=description, parameters=parameters),
            handler=handler,
        )

    def _register_builtins(self) -> None:
        self.register(
            name="read_target_profile",
            description=(
                "Read the full target profile including connection details,"
                " endpoint, display name, target kind, lab environment flag,"
                " allowlist status, and operator notes."
            ),
            parameters={
                "type": "object",
                "properties": {},
                "required": [],
            },
            handler=self._handle_read_target_profile,
        )

        self.register(
            name="analyze_security_surface",
            description=(
                "Analyze a specific security surface area of the target."
                " Returns relevant configuration data extracted from the"
                " target's connection details for the requested area."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "area": {
                        "type": "string",
                        "description": (
                            "The security area to analyze. One of:"
                            " admin_exposure, encryption_at_rest, mfa_coverage,"
                            " container_security, secrets_handling, backup_recovery,"
                            " logging, privilege_management, browser_security,"
                            " supply_chain, break_glass, scenario_catalog."
                        ),
                        "enum": sorted(AREA_KEY_MAP.keys()),
                    },
                },
                "required": ["area"],
            },
            handler=self._handle_analyze_security_surface,
        )

        self.register(
            name="submit_finding",
            description=(
                "Record a structured security finding discovered during analysis."
                " Each finding includes severity, confidence, the affected defense"
                " layer, and an actionable recommendation."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Short title for the finding."},
                    "description": {
                        "type": "string",
                        "description": "Detailed description of the security gap.",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["low", "medium", "high", "critical"],
                    },
                    "confidence": {
                        "type": "string",
                        "enum": ["low", "medium", "high"],
                    },
                    "layer": {
                        "type": "string",
                        "enum": [
                            "people", "endpoint", "application", "network",
                            "database", "secrets", "monitoring", "resilience",
                        ],
                    },
                    "affected_surface": {
                        "type": "string",
                        "description": "The specific surface area affected.",
                    },
                    "recommendation": {
                        "type": "string",
                        "description": "Actionable remediation recommendation.",
                    },
                    "rationale": {
                        "type": "string",
                        "description": "Why this finding matters for defense posture.",
                    },
                    "evidence_title": {
                        "type": "string",
                        "description": "Title for the supporting evidence.",
                    },
                    "evidence_content": {
                        "type": "string",
                        "description": "Content of the supporting evidence.",
                    },
                },
                "required": [
                    "title", "description", "severity", "confidence",
                    "layer", "affected_surface", "recommendation", "rationale",
                    "evidence_title", "evidence_content",
                ],
            },
            handler=self._handle_submit_finding,
        )

        self.register(
            name="query_scenario_catalog",
            description=(
                "Retrieve the scenario catalog from the target's connection"
                " details. Used in attack-defense lab mode to enumerate"
                " available simulation scenarios."
            ),
            parameters={
                "type": "object",
                "properties": {},
                "required": [],
            },
            handler=self._handle_query_scenario_catalog,
        )

    def _handle_read_target_profile(self) -> str:
        target = self.context.get("target", {})
        profile = {
            "display_name": target.get("display_name", "unknown"),
            "endpoint": target.get("endpoint", ""),
            "target_kind": target.get("target_kind", "site"),
            "is_lab_environment": target.get("is_lab_environment", True),
            "allowlisted": target.get("allowlisted", True),
            "connection_details": target.get("connection_details", {}),
            "notes": target.get("notes", ""),
        }
        return json.dumps(profile, indent=2)

    def _handle_analyze_security_surface(self, area: str) -> str:
        if area not in AREA_KEY_MAP:
            return json.dumps({
                "error": f"Unknown area: {area}",
                "available_areas": sorted(AREA_KEY_MAP.keys()),
            })

        connection = self.context.get("target", {}).get("connection_details", {})
        relevant_keys = AREA_KEY_MAP[area]
        result: dict[str, Any] = {
            "area": area,
            "data": {},
            "keys_present": [],
            "keys_missing": [],
        }

        for key in relevant_keys:
            if key in connection:
                result["data"][key] = connection[key]
                result["keys_present"].append(key)
            else:
                result["keys_missing"].append(key)

        return json.dumps(result, indent=2)

    def _handle_submit_finding(
        self,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        layer: str,
        affected_surface: str,
        recommendation: str,
        rationale: str,
        evidence_title: str,
        evidence_content: str,
    ) -> str:
        self._finding_counter += 1
        findings_store: list[dict[str, Any]] = self.context.setdefault("findings", [])
        finding = {
            "ordinal": self._finding_counter,
            "title": title,
            "description": description,
            "severity": severity,
            "confidence": confidence,
            "layer": layer,
            "affected_surface": affected_surface,
            "recommendation": recommendation,
            "rationale": rationale,
            "evidence": {
                "title": evidence_title,
                "content": evidence_content,
            },
        }
        findings_store.append(finding)
        return json.dumps({
            "status": "recorded",
            "ordinal": self._finding_counter,
            "title": title,
            "severity": severity,
        })

    def _handle_query_scenario_catalog(self) -> str:
        connection = self.context.get("target", {}).get("connection_details", {})
        catalog = connection.get("scenario_catalog")
        if catalog is None:
            return json.dumps({"scenarios": [], "note": "No scenario catalog configured."})
        return json.dumps({"scenarios": catalog})
