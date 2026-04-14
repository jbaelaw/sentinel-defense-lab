from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import (
    AssessmentMode,
    AssessmentProfileORM,
    AssetORM,
    AssetType,
    ControlMappingORM,
    DefensePlanORM,
    EvidenceItemORM,
    FindingORM,
    LabTargetORM,
    RunEventORM,
    RunORM,
)


def seed_demo_data(session: Session, *, force_reset: bool = False) -> None:
    if force_reset:
        session.execute(delete(RunEventORM))
        session.execute(delete(ControlMappingORM))
        session.execute(delete(EvidenceItemORM))
        session.execute(delete(DefensePlanORM))
        session.execute(delete(FindingORM))
        session.execute(delete(RunORM))
        session.execute(delete(AssessmentProfileORM))
        session.execute(delete(LabTargetORM))
        session.execute(delete(AssetORM))
        session.commit()

    existing_asset = session.scalars(select(AssetORM.id).limit(1)).first()
    if existing_asset:
        return

    assets = [
        AssetORM(
            name="Customer Portal Lab",
            asset_type=AssetType.SITE,
            owner="Web Platform Team",
            criticality="high",
            environment="lab",
            summary="Replica of the customer-facing web tier used to validate layered controls before production change windows.",
            lab_targets=[
                LabTargetORM(
                    target_kind=AssetType.SITE,
                    display_name="portal-lab-web-01",
                    endpoint="https://portal-lab.internal",
                    allowlisted=True,
                    is_lab_environment=True,
                    notes="Synthetic customer portal stack with mirrored authentication and admin flows.",
                    connection_details={
                        "tls_enforced": True,
                        "csp_enabled": False,
                        "admin_panel_exposed": True,
                        "waf_enabled": False,
                        "logging_coverage": "partial",
                        "dependency_age_days": 96,
                        "mfa_coverage": "partial",
                        "backup_tested": True,
                        "scenario_catalog": ["credential_abuse", "admin_surface_review"],
                    },
                )
            ],
        ),
        AssetORM(
            name="Payments Worker Lab",
            asset_type=AssetType.PROGRAM,
            owner="Runtime Engineering",
            criticality="critical",
            environment="lab",
            summary="Containerized background worker used to exercise secrets handling, egress control, and build integrity checks.",
            lab_targets=[
                LabTargetORM(
                    target_kind=AssetType.PROGRAM,
                    display_name="payments-worker-lab",
                    endpoint="ssh://payments-worker-lab.internal",
                    allowlisted=True,
                    is_lab_environment=True,
                    notes="Build pipeline mirror with synthetic data and no customer connectivity.",
                    connection_details={
                        "sbom_present": False,
                        "dependency_pinning": "partial",
                        "secrets_scan": False,
                        "container_root_user": True,
                        "egress_restricted": False,
                        "service_account_scope": "broad",
                        "logging_coverage": "good",
                        "break_glass_documented": False,
                        "scenario_catalog": ["supply_chain_review", "token_abuse"],
                    },
                )
            ],
        ),
        AssetORM(
            name="Analytics Warehouse Lab",
            asset_type=AssetType.DATABASE,
            owner="Data Platform",
            criticality="high",
            environment="lab",
            summary="Database sandbox used to validate backup, access governance, and sensitive data protection workflows.",
            lab_targets=[
                LabTargetORM(
                    target_kind=AssetType.DATABASE,
                    display_name="warehouse-lab-db",
                    endpoint="postgresql://warehouse-lab-db.internal:5432/warehouse",
                    allowlisted=True,
                    is_lab_environment=True,
                    notes="Masked dataset and isolated network segment for database posture exercises.",
                    connection_details={
                        "public_bind": False,
                        "tls_required": True,
                        "at_rest_encryption": False,
                        "backup_tested": False,
                        "privileged_role_count": 5,
                        "row_level_security": False,
                        "secrets_rotation_days": 180,
                        "audit_logging": "partial",
                        "scenario_catalog": ["privilege_review", "restore_validation"],
                    },
                )
            ],
        ),
    ]

    profiles = [
        AssessmentProfileORM(
            name="Baseline Defense Planner",
            mode=AssessmentMode.DEFENSE_PLANNER,
            description="Generates a prioritized baseline defense plan across configuration, identity, secrets, network, and recovery controls.",
            max_parallel_agents=4,
            control_frameworks=["NIST CSF", "CIS Controls", "OWASP ASVS"],
            include_attack_simulation=False,
            include_layered_view=False,
            guidance={
                "focus": ["configuration", "identity", "logging", "backup"],
                "lab_only": True,
            },
        ),
        AssessmentProfileORM(
            name="Layered Defense Review",
            mode=AssessmentMode.LAYERED_DEFENSE,
            description="Reframes findings as layered controls so operators can assign owners across people, endpoints, apps, network, database, and monitoring.",
            max_parallel_agents=4,
            control_frameworks=["NIST CSF", "CIS Controls", "OWASP ASVS"],
            include_attack_simulation=False,
            include_layered_view=True,
            guidance={
                "focus": ["layering", "owner mapping", "defense in depth"],
                "lab_only": True,
            },
        ),
        AssessmentProfileORM(
            name="Attack-Defense Lab Exercise",
            mode=AssessmentMode.ATTACK_DEFENSE_LAB,
            description="Runs lab-only adversary scenario simulations and maps every step to detection, blocking, and recovery controls.",
            max_parallel_agents=4,
            control_frameworks=["NIST CSF", "CIS Controls", "OWASP ASVS"],
            include_attack_simulation=True,
            include_layered_view=True,
            guidance={
                "focus": ["scenario replay", "blue-team alignment", "lab_only"],
                "lab_only": True,
            },
        ),
    ]

    session.add_all(assets)
    session.add_all(profiles)
    session.commit()
