from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import RunEventORM, RunORM


class AuditLedger:
    """Append-only hash-linked event ledger for every run."""

    def append(
        self, session: Session, run: RunORM, event_type: str, actor: str, payload: dict[str, Any]
    ) -> RunEventORM:
        last_event = session.scalars(
            select(RunEventORM)
            .where(RunEventORM.run_id == run.id)
            .order_by(RunEventORM.position.desc())
            .limit(1)
        ).first()

        position = 0 if last_event is None else last_event.position + 1
        prev_hash = "0" * 64 if last_event is None else last_event.event_hash
        digest_input = json.dumps(
            {
                "run_id": run.id,
                "position": position,
                "event_type": event_type,
                "actor": actor,
                "payload": payload,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        event_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()

        event = RunEventORM(
            run_id=run.id,
            position=position,
            event_type=event_type,
            actor=actor,
            payload=payload,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )
        session.add(event)
        session.flush()
        return event
