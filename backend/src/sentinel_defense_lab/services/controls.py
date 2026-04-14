from __future__ import annotations

from dataclasses import dataclass

from ..models import DefenseLayer


@dataclass(frozen=True)
class ControlTemplate:
    framework: str
    control_id: str
    title: str
    description: str
    priority: str


CONTROL_LIBRARY: dict[DefenseLayer, list[ControlTemplate]] = {
    DefenseLayer.APPLICATION: [
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V14.4",
            title="Administrative interface hardening",
            description="Restrict administrative surfaces with strong authentication and network boundaries.",
            priority="high",
        ),
        ControlTemplate(
            framework="CIS Controls",
            control_id="16.7",
            title="Application security testing",
            description="Run regular application security validation before promoting builds.",
            priority="medium",
        ),
        ControlTemplate(
            framework="NIST CSF",
            control_id="PR.AA-05",
            title="Protect application functions",
            description="Enforce security requirements for privileged application functions.",
            priority="high",
        ),
    ],
    DefenseLayer.NETWORK: [
        ControlTemplate(
            framework="NIST CSF",
            control_id="PR.PT-04",
            title="Protect communications",
            description="Segment and inspect network traffic for management and data planes.",
            priority="high",
        ),
        ControlTemplate(
            framework="CIS Controls",
            control_id="13.7",
            title="Secure network management",
            description="Keep management paths private and enforce allowlists for test environments.",
            priority="high",
        ),
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V9.1",
            title="Communication security",
            description="Protect data in transit with authenticated encryption and trusted endpoints.",
            priority="medium",
        ),
    ],
    DefenseLayer.DATABASE: [
        ControlTemplate(
            framework="NIST CSF",
            control_id="PR.DS-01",
            title="Protect stored data",
            description="Encrypt stored data and tightly control privileged database roles.",
            priority="high",
        ),
        ControlTemplate(
            framework="CIS Controls",
            control_id="3.11",
            title="Encrypt sensitive data",
            description="Apply encryption at rest and verify restore procedures.",
            priority="high",
        ),
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V8.3",
            title="Data protection",
            description="Apply least privilege and sensitive data protections in storage layers.",
            priority="medium",
        ),
    ],
    DefenseLayer.SECRETS: [
        ControlTemplate(
            framework="CIS Controls",
            control_id="3.4",
            title="Use secure secret stores",
            description="Store credentials in a managed vault and rotate them on a defined schedule.",
            priority="high",
        ),
        ControlTemplate(
            framework="NIST CSF",
            control_id="PR.AA-01",
            title="Manage identities and credentials",
            description="Separate human and machine secrets and rotate privileged credentials regularly.",
            priority="high",
        ),
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V2.10",
            title="Credential lifecycle",
            description="Protect application secrets and eliminate plaintext secret handling.",
            priority="medium",
        ),
    ],
    DefenseLayer.MONITORING: [
        ControlTemplate(
            framework="NIST CSF",
            control_id="DE.AE-03",
            title="Event correlation",
            description="Correlate control failures, authentication anomalies, and recovery signals.",
            priority="medium",
        ),
        ControlTemplate(
            framework="CIS Controls",
            control_id="8.11",
            title="Audit log review",
            description="Review logs for privileged changes, failed controls, and abnormal patterns.",
            priority="medium",
        ),
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V7.5",
            title="Security logging",
            description="Log security-significant events and make the logs tamper evident.",
            priority="medium",
        ),
    ],
    DefenseLayer.RESILIENCE: [
        ControlTemplate(
            framework="NIST CSF",
            control_id="RC.RP-01",
            title="Recovery plan execution",
            description="Maintain a tested recovery plan with owners, RTO, and restore evidence.",
            priority="high",
        ),
        ControlTemplate(
            framework="CIS Controls",
            control_id="11.5",
            title="Backup recovery testing",
            description="Perform backup restore tests on a schedule and record the results.",
            priority="high",
        ),
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V1.14",
            title="Operational resilience",
            description="Document and validate operational security recovery procedures.",
            priority="medium",
        ),
    ],
    DefenseLayer.PEOPLE: [
        ControlTemplate(
            framework="NIST CSF",
            control_id="PR.AT-01",
            title="Security awareness",
            description="Train operators on privileged workflows, break-glass paths, and incident response.",
            priority="medium",
        ),
        ControlTemplate(
            framework="CIS Controls",
            control_id="14.1",
            title="Awareness and skills",
            description="Ensure operators understand lab-only boundaries and security control ownership.",
            priority="medium",
        ),
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V1.1",
            title="Security ownership",
            description="Define security responsibilities for operators, developers, and reviewers.",
            priority="low",
        ),
    ],
    DefenseLayer.ENDPOINT: [
        ControlTemplate(
            framework="NIST CSF",
            control_id="PR.PS-02",
            title="Platform hardening",
            description="Harden endpoints and execution hosts with least privilege and secure defaults.",
            priority="medium",
        ),
        ControlTemplate(
            framework="CIS Controls",
            control_id="4.1",
            title="Secure configurations",
            description="Apply secure configuration baselines to workloads used in the lab.",
            priority="medium",
        ),
        ControlTemplate(
            framework="OWASP ASVS",
            control_id="V1.9",
            title="Secure deployment",
            description="Ensure secure host and runtime deployment controls are in place.",
            priority="low",
        ),
    ],
}


def _normalize_framework_name(framework: str) -> str:
    return framework.strip().lower()


def controls_for_layer(
    layer: DefenseLayer, allowed_frameworks: list[str] | None = None
) -> list[ControlTemplate]:
    controls = CONTROL_LIBRARY.get(layer, CONTROL_LIBRARY[DefenseLayer.APPLICATION])
    if not allowed_frameworks:
        return controls

    allowed = {_normalize_framework_name(framework) for framework in allowed_frameworks}
    filtered = [
        control
        for control in controls
        if _normalize_framework_name(control.framework) in allowed
    ]
    return filtered or controls
