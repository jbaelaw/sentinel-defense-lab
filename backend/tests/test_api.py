from __future__ import annotations

import time

from sentinel_defense_lab import database
from sentinel_defense_lab.models import AssessmentProfileORM


def wait_for_run_completion(client, run_id: str) -> dict:
    deadline = time.time() + 5
    while time.time() < deadline:
        response = client.get(f"/api/runs/{run_id}")
        payload = response.json()
        if payload["status"] not in {"queued", "running"}:
            return payload
        time.sleep(0.05)
    raise AssertionError("run did not finish in time")


def get_asset(assets: list[dict], asset_type: str) -> dict:
    return next(asset for asset in assets if asset["asset_type"] == asset_type)


def get_profile(profiles: list[dict], mode: str) -> dict:
    return next(profile for profile in profiles if profile["mode"] == mode)


def test_dashboard_and_assets_are_seeded(client) -> None:
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    payload = dashboard.json()
    assert payload["metrics"][0]["value"] >= 3
    assert payload["guardrails"]["lab_only"] is True
    assert payload["guardrails"]["blocked_patterns"]

    assets = client.get("/api/assets")
    assert assets.status_code == 200
    assert len(assets.json()) >= 3

    settings_response = client.get("/api/settings")
    assert settings_response.status_code == 200
    settings_payload = settings_response.json()
    assert settings_payload["app_version"] == "1.0.5"
    assert settings_payload["release_series"] == "1.0"
    assert settings_payload["max_parallel_runs"] == 4
    assert settings_payload["demo_reset_enabled"] is True
    assert settings_payload["supported_report_formats"] == ["markdown", "json", "pdf"]
    assert settings_payload["llm_provider"] == "mock"
    assert settings_payload["llm_model"] == "gpt-4o-mini"
    assert settings_payload["agent_max_steps"] == 40

    version_response = client.get("/api/version")
    assert version_response.status_code == 200
    assert version_response.json()["app_version"] == "1.0.5"

    frameworks_response = client.get("/api/catalog/frameworks")
    assert frameworks_response.status_code == 200
    assert frameworks_response.json()[0]["short_name"] == "NIST CSF"

    roles_response = client.get("/api/catalog/agent-roles")
    assert roles_response.status_code == 200
    assert roles_response.json()[0]["id"] == "SiteAgent"


def test_run_generates_findings_and_reports(client) -> None:
    assets = client.get("/api/assets").json()
    profiles = client.get("/api/profiles").json()
    site_asset = get_asset(assets, "site")
    layered_profile = get_profile(profiles, "layered_defense")

    response = client.post(
        "/api/runs",
        json={
            "asset_id": site_asset["id"],
            "profile_id": layered_profile["id"],
            "requested_agents": 4,
            "operator_notes": "Validate layered controls for release readiness.",
        },
    )
    assert response.status_code == 202
    run_id = response.json()["id"]

    run_payload = wait_for_run_completion(client, run_id)
    assert run_payload["status"] == "completed"
    assert run_payload["guardrail_status"] == "passed"
    assert run_payload["defense_plan"] is not None
    assert len(run_payload["findings"]) >= 4
    assert {
        finding["agent_role"] for finding in run_payload["findings"]
    } == {"SiteAgent", "AppAgent", "DbAgent", "PolicyAgent"}
    assert any(
        "explicit layer owner map" in finding["title"].lower()
        for finding in run_payload["findings"]
    )

    event_types = [event["event_type"] for event in run_payload["events"]]
    assert event_types.count("agent_dispatched") == 4
    assert event_types.count("agent_completed") == 4
    assert event_types.count("finding_recorded") == len(run_payload["findings"])
    for index, event in enumerate(run_payload["events"]):
        if index == 0:
            assert event["prev_hash"] == "0" * 64
        else:
            assert event["prev_hash"] == run_payload["events"][index - 1]["event_hash"]

    markdown_report = client.get(f"/api/runs/{run_id}/report?format=markdown")
    assert markdown_report.status_code == 200
    assert "Sentinel Defense Lab Report" in markdown_report.text
    assert "Layered view: `True`" in markdown_report.text

    json_report = client.get(f"/api/runs/{run_id}/report?format=json")
    assert json_report.status_code == 200
    json_plan = json_report.json()["plan"]
    assert json_plan["actions"]
    assert json_plan["capabilities"]["include_layered_view"] is True
    assert json_plan["agent_roles"] == ["SiteAgent", "AppAgent", "DbAgent", "PolicyAgent"]

    pdf_report = client.get(f"/api/runs/{run_id}/report?format=pdf")
    assert pdf_report.status_code == 200
    assert pdf_report.content.startswith(b"%PDF")


def test_attack_defense_mode_completes_with_scenario_findings(client) -> None:
    assets = client.get("/api/assets").json()
    profiles = client.get("/api/profiles").json()
    site_asset = get_asset(assets, "site")
    attack_profile = get_profile(profiles, "attack_defense_lab")

    response = client.post(
        "/api/runs",
        json={
            "asset_id": site_asset["id"],
            "profile_id": attack_profile["id"],
            "requested_agents": 4,
            "operator_notes": "Validate scenario-driven detection and recovery output.",
        },
    )
    assert response.status_code == 202

    run_payload = wait_for_run_completion(client, response.json()["id"])
    assert run_payload["status"] == "completed"
    assert run_payload["profile"]["include_attack_simulation"] is True
    assert run_payload["profile"]["include_layered_view"] is True
    titles = {finding["title"] for finding in run_payload["findings"]}
    assert "Credential abuse scenario needs stronger detection hooks" in titles
    assert "Scenario-to-response coverage needs an explicit drill record" in titles
    assert any("explicit layer owner map" in title.lower() for title in titles)
    assert run_payload["defense_plan"]["plan_json"]["capabilities"] == {
        "include_attack_simulation": True,
        "include_layered_view": True,
    }


def test_defense_planner_run_skips_layered_owner_map(client) -> None:
    assets = client.get("/api/assets").json()
    profiles = client.get("/api/profiles").json()
    program_asset = get_asset(assets, "program")
    planner_profile = get_profile(profiles, "defense_planner")

    response = client.post(
        "/api/runs",
        json={
            "asset_id": program_asset["id"],
            "profile_id": planner_profile["id"],
            "requested_agents": 4,
            "operator_notes": "Confirm planner mode stays focused on baseline remediation.",
        },
    )
    assert response.status_code == 202

    run_payload = wait_for_run_completion(client, response.json()["id"])
    assert run_payload["status"] == "completed"
    titles = {finding["title"] for finding in run_payload["findings"]}
    assert not any("explicit layer owner map" in title.lower() for title in titles)
    assert "Credential abuse scenario needs stronger detection hooks" not in titles
    assert run_payload["defense_plan"]["plan_json"]["capabilities"] == {
        "include_attack_simulation": False,
        "include_layered_view": False,
    }


def test_profile_frameworks_filter_control_mappings(client) -> None:
    profiles = client.get("/api/profiles").json()
    assets = client.get("/api/assets").json()
    layered_profile = get_profile(profiles, "layered_defense")
    site_asset = get_asset(assets, "site")

    with database.SessionLocal() as session:
        profile = session.get(AssessmentProfileORM, layered_profile["id"])
        assert profile is not None
        profile.control_frameworks = ["NIST CSF"]
        session.commit()

    response = client.post(
        "/api/runs",
        json={
            "asset_id": site_asset["id"],
            "profile_id": layered_profile["id"],
            "requested_agents": 4,
            "operator_notes": "Verify control mappings honor the selected framework subset.",
        },
    )
    assert response.status_code == 202

    run_payload = wait_for_run_completion(client, response.json()["id"])
    frameworks = {
        control["framework"]
        for finding in run_payload["findings"]
        for control in finding["control_mappings"]
    }
    assert frameworks == {"NIST CSF"}
