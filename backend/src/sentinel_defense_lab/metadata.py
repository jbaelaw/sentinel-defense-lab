"""Release metadata and public catalog data."""

from __future__ import annotations

APP_NAME = "Sentinel Defense Lab"
APP_VERSION = "1.0.0"
APP_AUTHOR = "Team JRTI"
RELEASE_SERIES = "1.0"
SAFE_SCOPE = "Lab-only attack-defense simulation and defense planning"
SUPPORTED_REPORT_FORMATS = ("markdown", "json", "pdf")
BLOCKED_ENDPOINT_PATTERNS = ("prod", "production", "live", "corp", "aws.com")

CONTROL_FRAMEWORKS = (
    {
        "id": "nist_csf",
        "name": "NIST Cybersecurity Framework",
        "short_name": "NIST CSF",
        "version": "2.0-aligned mapping",
        "description": (
            "Cross-functional mapping for identifying, protecting, detecting, responding to, "
            "and recovering from security control gaps."
        ),
        "primary_use": "Executive reporting and capability alignment",
    },
    {
        "id": "cis_controls",
        "name": "CIS Controls",
        "short_name": "CIS Controls",
        "version": "v8-aligned mapping",
        "description": (
            "Prioritized technical safeguards used to translate findings into implementable "
            "engineering actions."
        ),
        "primary_use": "Operational remediation planning",
    },
    {
        "id": "owasp_asvs",
        "name": "OWASP Application Security Verification Standard",
        "short_name": "OWASP ASVS",
        "version": "4.0.3-aligned mapping",
        "description": (
            "Application-centric control mapping used for authentication, session, data, and "
            "deployment findings."
        ),
        "primary_use": "Application and API security remediation",
    },
)

AGENT_ROLE_CATALOG = (
    {
        "id": "SiteAgent",
        "title": "Site Agent",
        "focus": "Web exposure, admin paths, browser-facing hardening, and session protections.",
    },
    {
        "id": "AppAgent",
        "title": "Application Agent",
        "focus": "Runtime hardening, build hygiene, secrets exposure, and workload privilege.",
    },
    {
        "id": "DbAgent",
        "title": "Database Agent",
        "focus": "Stored data protection, restore readiness, privileged role sprawl, and recovery.",
    },
    {
        "id": "PolicyAgent",
        "title": "Policy Agent",
        "focus": (
            "Identity policy, MFA coverage, operational logging, ownership boundaries, and "
            "break-glass readiness."
        ),
    },
)

SUPPORTED_LLM_PROVIDERS = ("mock", "openai")

DEFAULT_AGENT_CONFIG = {
    "max_steps": 40,
    "temperature": 0.2,
    "tool_budget": 20,
    "provider": "mock",
    "model": "gpt-4o-mini",
}
