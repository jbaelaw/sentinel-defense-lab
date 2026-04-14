"""Tests for the AI agent system: provider, tools, runtime, and integration."""

from __future__ import annotations

import json

from sentinel_defense_lab.agents.prompts import build_system_prompt
from sentinel_defense_lab.agents.provider import MockProvider
from sentinel_defense_lab.agents.runtime import AgentRunner
from sentinel_defense_lab.agents.tools import ToolRegistry

SITE_TARGET_CONTEXT = {
    "target": {
        "display_name": "portal-lab-web-01",
        "endpoint": "https://portal-lab.internal",
        "target_kind": "site",
        "is_lab_environment": True,
        "allowlisted": True,
        "connection_details": {
            "admin_panel_exposed": True,
            "csp_enabled": False,
            "waf_enabled": False,
            "tls_enforced": True,
            "scenario_catalog": ["credential_abuse", "admin_surface_review"],
            "logging_coverage": "partial",
            "mfa_coverage": "partial",
            "break_glass_documented": False,
        },
        "notes": "Synthetic web target for lab exercises.",
    }
}


def test_tool_registry_read_target_profile() -> None:
    registry = ToolRegistry(context=dict(SITE_TARGET_CONTEXT))
    from sentinel_defense_lab.agents.provider import ToolCall

    call = ToolCall(call_id="test-1", tool_name="read_target_profile", arguments={})
    result = registry.execute(call)
    assert not result.is_error
    profile = json.loads(result.content)
    assert profile["display_name"] == "portal-lab-web-01"
    assert profile["connection_details"]["admin_panel_exposed"] is True


def test_tool_registry_analyze_security_surface() -> None:
    registry = ToolRegistry(context=dict(SITE_TARGET_CONTEXT))
    from sentinel_defense_lab.agents.provider import ToolCall

    call = ToolCall(
        call_id="test-2",
        tool_name="analyze_security_surface",
        arguments={"area": "admin_exposure"},
    )
    result = registry.execute(call)
    assert not result.is_error
    data = json.loads(result.content)
    assert data["area"] == "admin_exposure"
    assert "admin_panel_exposed" in data["keys_present"]


def test_tool_registry_submit_finding_collects() -> None:
    registry = ToolRegistry(context=dict(SITE_TARGET_CONTEXT))
    from sentinel_defense_lab.agents.provider import ToolCall

    call = ToolCall(
        call_id="test-3",
        tool_name="submit_finding",
        arguments={
            "title": "Test finding",
            "description": "Test description",
            "severity": "high",
            "confidence": "high",
            "layer": "application",
            "affected_surface": "test-surface",
            "recommendation": "Fix it",
            "rationale": "Because",
            "evidence_title": "Test evidence",
            "evidence_content": "admin_panel_exposed=True",
        },
    )
    result = registry.execute(call)
    assert not result.is_error
    assert "recorded" in result.content

    findings = registry.context.get("findings", [])
    assert len(findings) == 1
    assert findings[0]["title"] == "Test finding"
    assert findings[0]["severity"] == "high"


def test_tool_registry_unknown_tool() -> None:
    registry = ToolRegistry(context={})
    from sentinel_defense_lab.agents.provider import ToolCall

    call = ToolCall(call_id="test-4", tool_name="nonexistent", arguments={})
    result = registry.execute(call)
    assert result.is_error
    assert "Unknown tool" in result.content


def test_mock_provider_full_loop_site_agent() -> None:
    provider = MockProvider(role="SiteAgent")
    registry = ToolRegistry(context=dict(SITE_TARGET_CONTEXT))
    prompt = build_system_prompt(
        role="SiteAgent", include_attack_simulation=False, include_layered_view=True
    )

    runner = AgentRunner(
        provider=provider,
        tool_registry=registry,
        role="SiteAgent",
        system_prompt=prompt,
        max_steps=40,
    )
    result = runner.run("Assess the site target portal-lab-web-01.")

    assert result.agent_role == "SiteAgent"
    assert result.total_steps > 0
    assert result.total_tokens > 0
    assert len(result.findings) >= 3

    step_actions = [s.action for s in result.steps]
    assert "tool_call" in step_actions
    assert "tool_result" in step_actions
    assert "final_answer" in step_actions

    tool_names_used = {s.tool_name for s in result.steps if s.tool_name}
    assert "read_target_profile" in tool_names_used
    assert "analyze_security_surface" in tool_names_used
    assert "submit_finding" in tool_names_used

    severities = {f.severity for f in result.findings}
    assert "high" in severities

    assert any("layer owner map" in f.title.lower() for f in result.findings)


def test_mock_provider_attack_mode_generates_attack_findings() -> None:
    provider = MockProvider(role="SiteAgent")
    registry = ToolRegistry(context=dict(SITE_TARGET_CONTEXT))
    prompt = build_system_prompt(
        role="SiteAgent", include_attack_simulation=True, include_layered_view=True
    )

    runner = AgentRunner(
        provider=provider,
        tool_registry=registry,
        role="SiteAgent",
        system_prompt=prompt,
        max_steps=40,
    )
    result = runner.run("Assess target in attack-defense mode.")

    titles = {f.title for f in result.findings}
    assert "Credential abuse scenario needs stronger detection hooks" in titles
    assert any("layer owner map" in t.lower() for t in titles)


def test_mock_provider_defense_planner_skips_supplements() -> None:
    provider = MockProvider(role="SiteAgent")
    registry = ToolRegistry(context=dict(SITE_TARGET_CONTEXT))
    prompt = build_system_prompt(
        role="SiteAgent", include_attack_simulation=False, include_layered_view=False
    )

    runner = AgentRunner(
        provider=provider,
        tool_registry=registry,
        role="SiteAgent",
        system_prompt=prompt,
        max_steps=40,
    )
    result = runner.run("Assess target in defense planner mode.")

    titles = {f.title for f in result.findings}
    assert "Credential abuse scenario needs stronger detection hooks" not in titles
    assert not any("layer owner map" in t.lower() for t in titles)


def test_mock_provider_policy_agent_attack_mode() -> None:
    provider = MockProvider(role="PolicyAgent")
    registry = ToolRegistry(context=dict(SITE_TARGET_CONTEXT))
    prompt = build_system_prompt(
        role="PolicyAgent", include_attack_simulation=True, include_layered_view=True
    )

    runner = AgentRunner(
        provider=provider,
        tool_registry=registry,
        role="PolicyAgent",
        system_prompt=prompt,
        max_steps=40,
    )
    result = runner.run("Assess policy and governance posture.")

    titles = {f.title for f in result.findings}
    assert "Scenario-to-response coverage needs an explicit drill record" in titles
    assert "Privileged access MFA coverage is only partial" in titles
    assert any("layer owner map" in t.lower() for t in titles)


def test_build_system_prompt_appends_supplements() -> None:
    base = build_system_prompt("SiteAgent", False, False)
    assert "attack simulation" not in base.lower()
    assert "layered defense mode" not in base.lower()

    with_attack = build_system_prompt("SiteAgent", True, False)
    assert "attack simulation" in with_attack.lower()
    assert "layered defense mode" not in with_attack.lower()

    with_both = build_system_prompt("SiteAgent", True, True)
    assert "attack simulation" in with_both.lower()
    assert "layered defense mode" in with_both.lower()


def test_build_system_prompt_rejects_unknown_role() -> None:
    try:
        build_system_prompt("UnknownRole", False, False)
        raise AssertionError("Should have raised ValueError")
    except ValueError as exc:
        assert "Unknown agent role" in str(exc)


def test_agent_completed_event_has_steps(client) -> None:
    """Verify agent_completed events carry step-level trace data."""
    import time

    assets = client.get("/api/assets").json()
    profiles = client.get("/api/profiles").json()
    site_asset = next(a for a in assets if a["asset_type"] == "site")
    layered_profile = next(p for p in profiles if p["mode"] == "layered_defense")

    response = client.post(
        "/api/runs",
        json={
            "asset_id": site_asset["id"],
            "profile_id": layered_profile["id"],
            "requested_agents": 4,
            "operator_notes": "Verify agent step trace.",
        },
    )
    assert response.status_code == 202
    run_id = response.json()["id"]

    deadline = time.time() + 5
    while time.time() < deadline:
        payload = client.get(f"/api/runs/{run_id}").json()
        if payload["status"] not in {"queued", "running"}:
            break
        time.sleep(0.05)

    assert payload["status"] == "completed"

    completed_events = [
        e for e in payload["events"] if e["event_type"] == "agent_completed"
    ]
    assert len(completed_events) == 4

    for event in completed_events:
        assert "steps" in event["payload"]
        assert "total_steps" in event["payload"]
        assert "total_tokens" in event["payload"]
        assert "summary" in event["payload"]
        steps = event["payload"]["steps"]
        assert len(steps) >= 4
        actions = {s["action"] for s in steps}
        assert "tool_call" in actions
        assert "tool_result" in actions

    site_event = next(e for e in completed_events if e["actor"] == "SiteAgent")
    tool_names = {s["tool_name"] for s in site_event["payload"]["steps"] if s.get("tool_name")}
    assert "read_target_profile" in tool_names
    assert "analyze_security_surface" in tool_names
    assert "submit_finding" in tool_names
