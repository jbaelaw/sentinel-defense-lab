from __future__ import annotations

import hashlib
import json

from sqlalchemy import select

from sentinel_defense_lab import database
from sentinel_defense_lab.models import AssessmentProfileORM, AssetORM, RunORM, RunStatus
from sentinel_defense_lab.services.audit import AuditLedger


def build_expected_hash(
    *, run_id: str, position: int, event_type: str, actor: str, payload: dict, prev_hash: str
) -> str:
    digest_input = json.dumps(
        {
            "run_id": run_id,
            "position": position,
            "event_type": event_type,
            "actor": actor,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()


def test_audit_ledger_creates_a_stable_hash_chain(client) -> None:
    ledger = AuditLedger()

    with database.SessionLocal() as session:
        asset = session.scalars(select(AssetORM)).first()
        profile = session.scalars(select(AssessmentProfileORM)).first()
        assert asset is not None
        assert profile is not None

        run = RunORM(
            asset_id=asset.id,
            lab_target_id=asset.lab_targets[0].id,
            profile_id=profile.id,
            mode=profile.mode,
            status=RunStatus.QUEUED,
            requested_agents=1,
            operator_notes="Audit chain verification run.",
            summary="Queued for audit verification.",
            overall_risk="low",
            guardrail_status="pending",
        )
        session.add(run)
        session.commit()
        session.refresh(run)

        first_payload = {"mode": run.mode.value, "requested_agents": 1}
        second_payload = {"finding_count": 2, "highest_severity": "medium"}

        first = ledger.append(session, run, "run_started", "RunCoordinator", first_payload)
        second = ledger.append(session, run, "agent_completed", "SiteAgent", second_payload)
        session.commit()

        assert first.position == 0
        assert first.prev_hash == "0" * 64
        assert first.event_hash == build_expected_hash(
            run_id=run.id,
            position=0,
            event_type="run_started",
            actor="RunCoordinator",
            payload=first_payload,
            prev_hash="0" * 64,
        )

        assert second.position == 1
        assert second.prev_hash == first.event_hash
        assert second.event_hash == build_expected_hash(
            run_id=run.id,
            position=1,
            event_type="agent_completed",
            actor="SiteAgent",
            payload=second_payload,
            prev_hash=first.event_hash,
        )
