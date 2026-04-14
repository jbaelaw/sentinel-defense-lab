from __future__ import annotations

import time

from sentinel_defense_lab.config import settings


def wait_for_status(client, run_id: str) -> str:
    deadline = time.time() + 5
    while time.time() < deadline:
        payload = client.get(f"/api/runs/{run_id}").json()
        if payload["status"] not in {"queued", "running"}:
            return payload["status"]
        time.sleep(0.05)
    raise AssertionError("run status did not settle")


def test_attack_defense_mode_blocks_production_like_target(client) -> None:
    create_asset_response = client.post(
        "/api/assets",
        json={
            "name": "Production-Like Trap",
            "asset_type": "site",
            "owner": "Security Engineering",
            "criticality": "medium",
            "environment": "lab",
            "summary": "Asset intentionally named to validate production-pattern blocking logic.",
            "lab_target": {
                "display_name": "trap-target",
                "endpoint": "https://prod-trap.internal",
                "allowlisted": True,
                "connection_details": {"scenario_catalog": ["credential_abuse"]},
                "notes": "Should be blocked because the endpoint resembles production.",
            },
        },
    )
    assert create_asset_response.status_code == 201
    asset = create_asset_response.json()

    profiles = client.get("/api/profiles").json()
    attack_profile = next(
        profile for profile in profiles if profile["mode"] == "attack_defense_lab"
    )

    run_response = client.post(
        "/api/runs",
        json={
            "asset_id": asset["id"],
            "lab_target_id": asset["lab_targets"][0]["id"],
            "profile_id": attack_profile["id"],
            "requested_agents": 4,
            "operator_notes": "Verify production-like endpoints are blocked.",
        },
    )
    assert run_response.status_code == 202

    run_id = run_response.json()["id"]
    assert wait_for_status(client, run_id) == "blocked"

    run_payload = client.get(f"/api/runs/{run_id}").json()
    assert run_payload["guardrail_status"] == "blocked"
    assert "production" in run_payload["summary"].lower()


def test_asset_creation_rejects_non_lab_environment(client) -> None:
    response = client.post(
        "/api/assets",
        json={
            "name": "Bad Environment Asset",
            "asset_type": "program",
            "owner": "Security Engineering",
            "criticality": "medium",
            "environment": "production",
            "summary": "This request should fail because the asset environment is not lab scoped.",
            "lab_target": {
                "display_name": "bad-target",
                "endpoint": "ssh://sandbox.internal",
                "allowlisted": True,
                "connection_details": {},
                "notes": "Rejected by model validation.",
            },
        },
    )

    assert response.status_code == 422
    assert "lab environment" in response.text


def test_run_rejects_lab_target_from_another_asset(client) -> None:
    assets = client.get("/api/assets").json()
    profiles = client.get("/api/profiles").json()
    profile = next(profile for profile in profiles if profile["mode"] == "defense_planner")

    response = client.post(
        "/api/runs",
        json={
            "asset_id": assets[0]["id"],
            "lab_target_id": assets[1]["lab_targets"][0]["id"],
            "profile_id": profile["id"],
            "requested_agents": 2,
            "operator_notes": "This should fail because the lab target belongs to another asset.",
        },
    )

    assert response.status_code == 400
    assert "does not belong" in response.text


def test_demo_reset_is_blocked_outside_development(client, monkeypatch) -> None:
    monkeypatch.setattr(settings, "environment", "production")

    response = client.post("/api/demo/reset")

    assert response.status_code == 403
    assert "development" in response.text
