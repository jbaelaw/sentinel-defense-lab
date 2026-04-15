# API Reference

Version: `1.0.5` | Author: Team JRTI | Release series: `1.0`

---

## Overview

The Sentinel Defense Lab backend exposes a RESTful API under the `/api` prefix. All endpoints are designed for the React operator console and local tooling. The API enforces lab-only scope through guardrails and validation rules.

Base URL during local development: `http://127.0.0.1:8400`

The root path `GET /` returns service metadata:

```json
{
  "name": "Sentinel Defense Lab",
  "version": "1.0.5",
  "release_series": "1.0",
  "docs": "/docs",
  "health": "/api/health",
  "scope": "Lab-only attack-defense simulation and defense planning"
}
```

Interactive API documentation is available at `/docs` (Swagger UI) and `/redoc` (ReDoc), generated automatically by FastAPI.

---

## Health and Metadata

### GET /api/health

Returns service liveness and runtime metadata.

**Response: 200 OK**

```json
{
  "status": "ok",
  "service": "Sentinel Defense Lab",
  "version": "1.0.5",
  "release_series": "1.0",
  "author": "Team JRTI",
  "scope": "Lab-only attack-defense simulation and defense planning",
  "max_parallel_agents": 4
}
```

| Field | Type | Description |
|---|---|---|
| `status` | string | Always `"ok"` when the service is responding |
| `service` | string | Application name |
| `version` | string | Current release version |
| `release_series` | string | Major.minor series |
| `author` | string | Authoring team |
| `scope` | string | Safety scope statement |
| `max_parallel_agents` | integer | Configured maximum parallel agents per run |

### GET /api/version

Returns release metadata for UI or automation clients.

**Response: 200 OK**

```json
{
  "app_name": "Sentinel Defense Lab",
  "app_version": "1.0.5",
  "release_series": "1.0",
  "safe_scope": "Lab-only attack-defense simulation and defense planning"
}
```

| Field | Type | Description |
|---|---|---|
| `app_name` | string | Application name |
| `app_version` | string | Current release version |
| `release_series` | string | Major.minor series |
| `safe_scope` | string | Safety scope statement |

### GET /api/settings

Returns the effective API settings exposed to the frontend.

**Response: 200 OK**

```json
{
  "app_name": "Sentinel Defense Lab",
  "app_version": "1.0.5",
  "release_series": "1.0",
  "safe_scope": "Lab-only attack-defense simulation and defense planning",
  "max_parallel_agents": 4,
  "max_parallel_runs": 4,
  "demo_reset_enabled": true,
  "frontend_origins": [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:4173",
    "http://localhost:4173"
  ],
  "blocked_patterns": ["prod", "production", "live", "corp", "aws.com"],
  "supported_report_formats": ["markdown", "json", "pdf"],
  "llm_provider": "mock",
  "llm_model": "gpt-4o-mini",
  "agent_max_steps": 40
}
```

| Field | Type | Description |
|---|---|---|
| `app_name` | string | Application name |
| `app_version` | string | Current release version |
| `release_series` | string | Major.minor series |
| `safe_scope` | string | Safety scope statement |
| `max_parallel_agents` | integer | Global parallel agent ceiling per run |
| `max_parallel_runs` | integer | Concurrent run worker ceiling |
| `demo_reset_enabled` | boolean | Whether `POST /api/demo/reset` is available; derived from `settings.allow_demo_reset` AND `settings.environment == "development"` |
| `frontend_origins` | string[] | Configured CORS allowed origins |
| `blocked_patterns` | string[] | Endpoint substrings that trigger guardrail blocks |
| `supported_report_formats` | string[] | Available report export formats |
| `llm_provider` | string | Active LLM provider (`"mock"` or `"openai"`) |
| `llm_model` | string | Configured LLM model identifier |
| `agent_max_steps` | integer | Maximum agent loop iterations per agent |

### GET /api/dashboard

Returns aggregated metrics, recent runs, risk distribution, and guardrail configuration for the operator dashboard.

**Response: 200 OK**

```json
{
  "metrics": [
    { "label": "Assets", "value": 3, "trend": "stable" },
    { "label": "Profiles", "value": 3, "trend": "stable" },
    { "label": "Active runs", "value": 0, "trend": "watch" },
    { "label": "High-risk findings", "value": 5, "trend": "prioritize" }
  ],
  "recent_runs": [ ... ],
  "risk_distribution": [
    { "severity": "low", "count": 2 },
    { "severity": "medium", "count": 4 },
    { "severity": "high", "count": 3 },
    { "severity": "critical", "count": 0 }
  ],
  "guardrails": {
    "lab_only": true,
    "blocked_patterns": ["prod", "production", "live", "corp", "aws.com"],
    "max_parallel_agents": 4
  }
}
```

| Field | Type | Description |
|---|---|---|
| `metrics` | DashboardMetric[] | Array of four summary metrics |
| `metrics[].label` | string | Metric display label |
| `metrics[].value` | integer | Current count |
| `metrics[].trend` | string | Trend indicator: `"stable"`, `"watch"`, or `"prioritize"` |
| `recent_runs` | RunSummary[] | Up to 5 most recent runs (see Run Summary shape below) |
| `risk_distribution` | RiskBucket[] | Finding counts by severity level |
| `risk_distribution[].severity` | string | One of `low`, `medium`, `high`, `critical` |
| `risk_distribution[].count` | integer | Number of findings at this severity |
| `guardrails` | object | Active guardrail configuration |
| `guardrails.lab_only` | boolean | Always `true` |
| `guardrails.blocked_patterns` | string[] | Blocked endpoint substrings |
| `guardrails.max_parallel_agents` | integer | Agent ceiling |

The "High-risk findings" metric is the sum of findings with severity `high` and `critical`.

---

## Catalog Endpoints

### GET /api/catalog/modes

Returns available assessment modes with their safety scope labels.

**Response: 200 OK**

```json
[
  {
    "id": "defense_planner",
    "title": "Defense Planner",
    "description": "Prioritized baseline hardening plan across identity, network, secrets, logging, and recovery.",
    "safe_scope": "lab_only"
  },
  {
    "id": "layered_defense",
    "title": "Layered Defense",
    "description": "Reframes findings across people, endpoint, application, network, database, secrets, monitoring, and resilience layers.",
    "safe_scope": "lab_only"
  },
  {
    "id": "attack_defense_lab",
    "title": "Attack-Defense Lab",
    "description": "Runs scenario-driven lab simulations and maps every step to detection, blocking, and recovery controls.",
    "safe_scope": "lab_only_simulation"
  }
]
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Mode identifier (enum value) |
| `title` | string | Human-readable mode title |
| `description` | string | Mode description |
| `safe_scope` | string | Safety scope label: `"lab_only"` or `"lab_only_simulation"` |

### GET /api/catalog/frameworks

Returns the control framework catalog used by the reporting layer.

**Response: 200 OK**

```json
[
  {
    "id": "nist_csf",
    "name": "NIST Cybersecurity Framework",
    "short_name": "NIST CSF",
    "version": "2.0-aligned mapping",
    "description": "Cross-functional mapping for identifying, protecting, detecting, responding to, and recovering from security control gaps.",
    "primary_use": "Executive reporting and capability alignment"
  },
  {
    "id": "cis_controls",
    "name": "CIS Controls",
    "short_name": "CIS Controls",
    "version": "v8-aligned mapping",
    "description": "Prioritized technical safeguards used to translate findings into implementable engineering actions.",
    "primary_use": "Operational remediation planning"
  },
  {
    "id": "owasp_asvs",
    "name": "OWASP Application Security Verification Standard",
    "short_name": "OWASP ASVS",
    "version": "4.0.3-aligned mapping",
    "description": "Application-centric control mapping used for authentication, session, data, and deployment findings.",
    "primary_use": "Application and API security remediation"
  }
]
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Framework identifier |
| `name` | string | Full framework name |
| `short_name` | string | Abbreviated name |
| `version` | string | Alignment version |
| `description` | string | Framework description |
| `primary_use` | string | Primary use case |

### GET /api/catalog/agent-roles

Returns the parallel assessment role catalog used by the coordinator.

**Response: 200 OK**

```json
[
  {
    "id": "SiteAgent",
    "title": "Site Agent",
    "focus": "Web exposure, admin paths, browser-facing hardening, and session protections."
  },
  {
    "id": "AppAgent",
    "title": "Application Agent",
    "focus": "Runtime hardening, build hygiene, secrets exposure, and workload privilege."
  },
  {
    "id": "DbAgent",
    "title": "Database Agent",
    "focus": "Stored data protection, restore readiness, privileged role sprawl, and recovery."
  },
  {
    "id": "PolicyAgent",
    "title": "Policy Agent",
    "focus": "Identity policy, MFA coverage, operational logging, ownership boundaries, and break-glass readiness."
  }
]
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Role identifier used internally by the coordinator |
| `title` | string | Human-readable role title |
| `focus` | string | Description of the agent's assessment focus areas |

---

## Asset Endpoints

### GET /api/assets

Lists all registered lab assets with their associated lab targets, ordered by creation date (most recent first).

**Response: 200 OK**

```json
[
  {
    "id": "uuid",
    "name": "Customer Portal Lab",
    "asset_type": "site",
    "owner": "Web Platform Team",
    "criticality": "high",
    "environment": "lab",
    "summary": "Replica of the customer-facing web tier...",
    "created_at": "2026-04-14T00:00:00+00:00",
    "lab_targets": [
      {
        "id": "uuid",
        "asset_id": "uuid",
        "target_kind": "site",
        "display_name": "portal-lab-web-01",
        "endpoint": "https://portal-lab.internal",
        "is_lab_environment": true,
        "allowlisted": true,
        "connection_details": { ... },
        "notes": "Synthetic customer portal stack...",
        "created_at": "2026-04-14T00:00:00+00:00"
      }
    ]
  }
]
```

### POST /api/assets

Creates a new lab-scoped asset and its primary lab target.

**Request Body:**

```json
{
  "name": "Customer Portal Lab",
  "asset_type": "site",
  "owner": "Web Platform Team",
  "criticality": "high",
  "environment": "lab",
  "summary": "Replica of the customer-facing web tier used for pre-release security validation.",
  "lab_target": {
    "display_name": "portal-lab-web-01",
    "endpoint": "https://portal-lab.internal",
    "allowlisted": true,
    "connection_details": {
      "tls_enforced": true,
      "csp_enabled": false,
      "admin_panel_exposed": true,
      "scenario_catalog": ["credential_abuse", "admin_surface_review"]
    },
    "notes": "Synthetic traffic and isolated data only."
  }
}
```

**Request Body Fields:**

| Field | Type | Constraints | Description |
|---|---|---|---|
| `name` | string | 3-120 characters; trimmed | Asset display name |
| `asset_type` | string | One of `site`, `program`, `database` | Asset category |
| `owner` | string | 2-120 characters; trimmed | Owning team or individual |
| `criticality` | string | Default `"medium"`; trimmed | Business criticality level |
| `environment` | string | Must be `"lab"` (enforced by validator) | Environment scope |
| `summary` | string | 10-1000 characters; trimmed | Non-trivial description |
| `lab_target` | object | Required | Primary lab target definition |
| `lab_target.display_name` | string | 3-120 characters; trimmed | Target display name |
| `lab_target.endpoint` | string | 3-255 characters; trimmed | Target endpoint URL |
| `lab_target.allowlisted` | boolean | Default `true` | Whether the target is on the approved lab allowlist |
| `lab_target.connection_details` | object | Default `{}` | Freeform metadata consumed by agent tools |
| `lab_target.notes` | string | Default `""`; trimmed | Operator notes |

**Validation Rules:**

- The `environment` field must equal `"lab"` (case-insensitive). Any other value results in a 422 error.
- All string fields are stripped of leading and trailing whitespace.
- `is_lab_environment` is always set to `true` on the created `LabTarget` regardless of input.
- `target_kind` is automatically set to match the parent asset's `asset_type`.

**Response: 201 Created**

Returns the created asset in the same shape as `GET /api/assets` items.

**Error Responses:**

| Status | Condition |
|---|---|
| 422 | Validation failure (field length, environment not `"lab"`, etc.) |

---

## Profile Endpoints

### GET /api/profiles

Returns seeded assessment profiles ordered by name ascending.

**Response: 200 OK**

```json
[
  {
    "id": "uuid",
    "name": "Attack-Defense Lab Exercise",
    "mode": "attack_defense_lab",
    "description": "Runs lab-only adversary scenario simulations...",
    "max_parallel_agents": 4,
    "control_frameworks": ["NIST CSF", "CIS Controls", "OWASP ASVS"],
    "include_attack_simulation": true,
    "include_layered_view": true,
    "guidance": {
      "focus": ["scenario replay", "blue-team alignment", "lab_only"],
      "lab_only": true
    }
  }
]
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Profile UUID |
| `name` | string | Profile display name |
| `mode` | string | Assessment mode: `defense_planner`, `layered_defense`, or `attack_defense_lab` |
| `description` | string | Profile description |
| `max_parallel_agents` | integer | Maximum agents for runs using this profile |
| `control_frameworks` | string[] | Enabled control frameworks for control mapping |
| `include_attack_simulation` | boolean | Whether the profile enables attack simulation supplements |
| `include_layered_view` | boolean | Whether the profile enables layered defense view supplements |
| `guidance` | object | Freeform guidance metadata |

---

## Run Endpoints

### GET /api/runs

Returns all run summaries ordered by creation date (most recent first).

**Response: 200 OK**

Returns an array of run summary objects (see Run Summary shape below).

### Run Summary Shape

```json
{
  "id": "uuid",
  "asset_id": "uuid",
  "lab_target_id": "uuid",
  "profile_id": "uuid",
  "mode": "defense_planner",
  "status": "completed",
  "requested_agents": 4,
  "operator_notes": "Validate layered controls before release sign-off.",
  "summary": "Customer Portal Lab completed in defense_planner mode with 6 findings...",
  "overall_risk": "high",
  "guardrail_status": "passed",
  "created_at": "2026-04-14T00:00:00+00:00",
  "started_at": "2026-04-14T00:00:01+00:00",
  "completed_at": "2026-04-14T00:00:05+00:00"
}
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Run UUID |
| `asset_id` | string | Associated asset UUID |
| `lab_target_id` | string | Associated lab target UUID |
| `profile_id` | string | Associated profile UUID |
| `mode` | string | Assessment mode |
| `status` | string | `queued`, `running`, `completed`, `blocked`, or `failed` |
| `requested_agents` | integer | Number of agents assigned |
| `operator_notes` | string | Operator-provided notes |
| `summary` | string | Executive summary (set on completion) |
| `overall_risk` | string | Computed risk: `low`, `medium`, `high`, `critical` |
| `guardrail_status` | string | `pending`, `passed`, `blocked`, or `error` |
| `created_at` | string | ISO-8601 creation timestamp |
| `started_at` | string or null | ISO-8601 execution start timestamp |
| `completed_at` | string or null | ISO-8601 completion timestamp |

### POST /api/runs

Queues a new run and immediately dispatches it to the `RunCoordinator` for background execution.

**Request Body:**

```json
{
  "asset_id": "uuid",
  "lab_target_id": "uuid-or-null",
  "profile_id": "uuid",
  "requested_agents": 4,
  "operator_notes": "Validate layered controls before release sign-off."
}
```

| Field | Type | Constraints | Description |
|---|---|---|---|
| `asset_id` | string | Required | UUID of the asset to assess |
| `lab_target_id` | string or null | Optional | UUID of a specific lab target; if null, the oldest target for the asset is used |
| `profile_id` | string | Required | UUID of the assessment profile |
| `requested_agents` | integer | Default `4`; minimum `1` | Number of parallel agents requested |
| `operator_notes` | string | Default `""`; trimmed | Operator notes attached to the run |

**Execution Behavior:**

- `requested_agents` is capped to the minimum of: the requested value, the profile's `max_parallel_agents`, and the global `settings.max_parallel_agents`.
- If `lab_target_id` is provided, it must belong to the specified asset (validated).
- If `lab_target_id` is null, the system selects the oldest lab target belonging to the asset.
- A `run_requested` audit event is appended before the run is dispatched.
- The run is dispatched to the `RunCoordinator`'s background thread pool.

**Response: 202 Accepted**

Returns the run summary object in the `queued` state.

**Error Responses:**

| Status | Condition |
|---|---|
| 400 | Lab target does not belong to the selected asset |
| 400 | Asset has no lab target |
| 404 | Asset or profile not found |
| 409 | Integrity constraint violated |
| 422 | Validation failure |

### GET /api/runs/{run_id}

Returns the full run detail including all related data.

**Response: 200 OK**

```json
{
  "id": "uuid",
  "asset_id": "uuid",
  "lab_target_id": "uuid",
  "profile_id": "uuid",
  "mode": "defense_planner",
  "status": "completed",
  "requested_agents": 4,
  "operator_notes": "",
  "summary": "...",
  "overall_risk": "high",
  "guardrail_status": "passed",
  "created_at": "...",
  "started_at": "...",
  "completed_at": "...",
  "asset": {
    "id": "uuid",
    "name": "Customer Portal Lab",
    "asset_type": "site",
    "owner": "Web Platform Team",
    "criticality": "high",
    "environment": "lab",
    "summary": "...",
    "created_at": "...",
    "lab_targets": [ ... ]
  },
  "lab_target": {
    "id": "uuid",
    "asset_id": "uuid",
    "target_kind": "site",
    "display_name": "portal-lab-web-01",
    "endpoint": "https://portal-lab.internal",
    "is_lab_environment": true,
    "allowlisted": true,
    "connection_details": { ... },
    "notes": "...",
    "created_at": "..."
  },
  "profile": {
    "id": "uuid",
    "name": "Baseline Defense Planner",
    "mode": "defense_planner",
    "description": "...",
    "max_parallel_agents": 4,
    "control_frameworks": ["NIST CSF", "CIS Controls", "OWASP ASVS"],
    "include_attack_simulation": false,
    "include_layered_view": false,
    "guidance": { ... }
  },
  "findings": [
    {
      "id": "uuid",
      "ordinal": 1,
      "agent_role": "SiteAgent",
      "title": "Administrative interface is exposed inside the lab path",
      "description": "...",
      "severity": "high",
      "confidence": "high",
      "layer": "application",
      "affected_surface": "admin-interface",
      "recommendation": "...",
      "rationale": "...",
      "evidence_items": [
        {
          "id": "uuid",
          "source_type": "agent_analysis",
          "title": "admin_panel_exposed check",
          "content": "admin_panel_exposed=True",
          "content_type": "text/plain",
          "extra": {},
          "created_at": "..."
        }
      ],
      "control_mappings": [
        {
          "framework": "OWASP ASVS",
          "control_id": "V14.4",
          "title": "Administrative interface hardening",
          "description": "...",
          "priority": "high"
        }
      ]
    }
  ],
  "defense_plan": {
    "executive_summary": "Customer Portal Lab completed in defense_planner mode with 6 findings. Highest risk assessed as high.",
    "markdown": "# Sentinel Defense Lab Report: Customer Portal Lab\n...",
    "plan_json": {
      "executive_summary": "...",
      "generated_by_version": "1.0.5",
      "generated_at": "...",
      "mode": "defense_planner",
      "agent_roles": ["SiteAgent", "AppAgent", "DbAgent", "PolicyAgent"],
      "capabilities": {
        "include_attack_simulation": false,
        "include_layered_view": false
      },
      "actions": [ ... ],
      "findings_by_layer": { ... },
      "frameworks": ["NIST CSF", "CIS Controls", "OWASP ASVS"],
      "supported_report_formats": ["markdown", "json", "pdf"]
    }
  },
  "events": [
    {
      "position": 0,
      "event_type": "run_requested",
      "actor": "operator",
      "payload": {
        "profile": "Baseline Defense Planner",
        "mode": "defense_planner",
        "requested_agents": 4
      },
      "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
      "event_hash": "a1b2c3...",
      "created_at": "..."
    }
  ]
}
```

The run detail extends the run summary with the following nested objects:

| Field | Type | Description |
|---|---|---|
| `asset` | AssetRead | Full asset with nested lab targets |
| `lab_target` | LabTargetRead | The specific lab target used for this run |
| `profile` | AssessmentProfileRead | The assessment profile used for this run |
| `findings` | FindingRead[] | All findings sorted by ordinal, each with nested `evidence_items` and `control_mappings` |
| `defense_plan` | DefensePlanRead or null | Null if the run has not completed; otherwise contains `executive_summary`, `markdown`, and `plan_json` |
| `events` | RunEventRead[] | All audit events sorted by position |

**Error Responses:**

| Status | Condition |
|---|---|
| 404 | Run not found |

### GET /api/runs/{run_id}/report

Exports a completed run report in one of three formats.

**Query Parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `format` | string | `"markdown"` | One of `markdown`, `json`, `pdf` |

**Response by Format:**

| Format | Status | Content-Type | Body |
|---|---|---|---|
| `markdown` | 200 | `text/markdown` | Raw Markdown report text (from `defense_plan.markdown`) |
| `json` | 200 | `application/json` | Structured JSON containing `run`, `asset`, `profile`, `findings`, and `plan` |
| `pdf` | 200 | `application/pdf` | Binary PDF with `Content-Disposition: attachment` header |

**JSON Export Shape:**

```json
{
  "run": { ... },
  "asset": { ... },
  "profile": { ... },
  "findings": [ ... ],
  "plan": { ... }
}
```

| Field | Type | Description |
|---|---|---|
| `run` | RunSummary | Run summary fields |
| `asset` | AssetRead | Full asset with lab targets |
| `profile` | AssessmentProfileRead | Assessment profile |
| `findings` | FindingRead[] | All findings with evidence and control mappings |
| `plan` | object | The `plan_json` payload from the defense plan |

**PDF Export:**

The PDF filename is derived from the asset name: non-alphanumeric characters (excluding `.` and `-`) are replaced with hyphens, lowercased, leading/trailing hyphens stripped, and suffixed with `-report.pdf`. The `Content-Disposition` header triggers a browser download.

**Error Responses:**

| Status | Condition |
|---|---|
| 400 | Unsupported report format |
| 404 | Run not found |
| 409 | Run report is not ready yet (defense plan is null) |

---

## Demo Endpoint

### POST /api/demo/reset

Recreates the demo seed data for local development. Deletes all existing data (run events, control mappings, evidence items, defense plans, findings, runs, profiles, lab targets, assets) and re-seeds from the built-in fixtures.

**Access Controls:**

This endpoint enforces three checks before executing:

1. `SDL_ALLOW_DEMO_RESET` must be `true` (default: `true`).
2. `SDL_ENVIRONMENT` (via `settings.environment`) must be `"development"` (default: `"development"`).
3. If `SDL_DEMO_RESET_LOCAL_ONLY` is `true` (default: `true`), the request must originate from `127.0.0.1`, `::1`, `localhost`, or `testclient`.

**Response: 200 OK**

```json
{
  "status": "reset"
}
```

**Error Responses:**

| Status | Condition |
|---|---|
| 403 | Demo reset is disabled |
| 403 | Demo reset is only available in development |
| 403 | Demo reset is limited to local requests |

---

## Guardrail Behavior

The `RunCoordinator` enforces guardrails before any agent execution begins. A run is blocked (status set to `blocked`, guardrail_status set to `"blocked"`) if any of the following conditions are violated:

| Check | Condition | Violation Message |
|---|---|---|
| Lab environment | `target.is_lab_environment` must be `True` | "Runs are blocked unless the target is explicitly marked as a lab environment." |
| Allowlist | `target.allowlisted` must be `True` | "Runs are blocked unless the target is on the approved lab allowlist." |
| Blocked patterns | `target.endpoint` must not contain (case-insensitive) any of: `prod`, `production`, `live`, `corp`, `aws.com` | "Runs are blocked because the endpoint resembles a production destination." |
| Scenario catalog | If `profile.include_attack_simulation` is `True`, `connection_details.scenario_catalog` must be non-empty | "AttackDefenseLabMode requires a scenario catalog and isolated lab fixture metadata." |

On guardrail failure, a `run_blocked` audit event is appended with the `GuardrailEngine` actor and the violation reason.

---

## Agent Step Data in agent_completed Events

When an agent completes, the `agent_completed` audit event payload contains detailed step data:

```json
{
  "finding_count": 3,
  "highest_severity": "high",
  "total_steps": 12,
  "total_tokens": 275,
  "summary": "SiteAgent completed with 3 finding(s) across 4 tool call(s)...",
  "steps": [
    {
      "step_number": 1,
      "action": "tool_call",
      "tool_name": "read_target_profile",
      "tool_input": {}
    },
    {
      "step_number": 2,
      "action": "tool_result",
      "tool_name": "read_target_profile",
      "tool_output": "{\"display_name\": \"portal-lab-web-01\", ...}"
    },
    {
      "step_number": 11,
      "action": "final_answer",
      "content": "Assessment complete. SiteAgent submitted 3 finding(s)..."
    }
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `finding_count` | integer | Number of findings submitted by this agent |
| `highest_severity` | string | Highest severity among the agent's findings: `low`, `medium`, `high`, or `critical` |
| `total_steps` | integer | Total steps in the agent's execution loop |
| `total_tokens` | integer | Cumulative token count across all LLM calls |
| `summary` | string | Agent-generated execution summary |
| `steps` | object[] | Array of step records |
| `steps[].step_number` | integer | Sequential step number |
| `steps[].action` | string | `tool_call`, `tool_result`, or `final_answer` |
| `steps[].tool_name` | string or absent | Tool name (present for `tool_call` and `tool_result`) |
| `steps[].tool_input` | object or absent | Tool arguments (present for `tool_call`) |
| `steps[].tool_output` | string or absent | Tool output (present for `tool_result`; truncated to 2000 characters) |
| `steps[].content` | string or absent | Text content (present for `final_answer`; truncated to 2000 characters) |

---

## Error Behavior

All API error responses follow the standard FastAPI `HTTPException` format:

```json
{
  "detail": "Error message string"
}
```

Representative error conditions:

| Status Code | Condition |
|---|---|
| 400 | Unsupported report format, lab target ownership mismatch, asset has no lab target |
| 403 | Demo reset denied (disabled, wrong environment, or non-local request) |
| 404 | Asset, profile, or run not found |
| 409 | Requested report is not ready yet (run has not completed), integrity constraint violated |
| 422 | Request body validation failure (missing fields, invalid types, constraint violations) |
