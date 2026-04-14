# Architecture

Version: `1.0.0` | Author: Team JRTI | Release series: `1.0`

---

## System Overview

Sentinel Defense Lab is a multi-agent security defense planning platform designed exclusively for lab-scoped environments. It enables operators to register approved lab assets (sites, programs, and databases), execute parallel agent-driven security assessments, and produce auditable defense plans with control-framework-aligned findings.

The system is composed of three principal layers:

- **FastAPI backend** -- Exposes a RESTful API that manages assets, lab targets, assessment profiles, runs, findings, evidence, control mappings, defense plans, and audit events. Persists all data through SQLAlchemy to either SQLite (default local) or PostgreSQL (Docker Compose).
- **React frontend** -- A single-page operator console that drives the workflow from asset registration through run creation, timeline review, findings triage, and report export. Built with React 19, TypeScript 6, and Vite 8.
- **RunCoordinator** -- The execution engine that orchestrates up to four parallel assessment agents per run, enforces guardrails, persists normalized findings, synthesizes defense plans, and maintains a tamper-evident audit ledger.

```mermaid
flowchart LR
    ReactUi["React UI"] --> FastApiApi["FastAPI API"]
    FastApiApi --> RunCoordinator["RunCoordinator"]
    RunCoordinator --> AgentPool["AgentPool (ThreadPoolExecutor)"]
    AgentPool --> SiteAgent["SiteAgent"]
    AgentPool --> AppAgent["AppAgent"]
    AgentPool --> DbAgent["DbAgent"]
    AgentPool --> PolicyAgent["PolicyAgent"]
    RunCoordinator --> AuditLedger["AuditLedger"]
    RunCoordinator --> FindingsStore["FindingsStore"]
    FindingsStore --> ReportBuilder["ReportBuilder"]
    AuditLedger --> ReportBuilder
    ReportBuilder --> ReactUi
```

---

## Agent System Architecture

The agent system lives under `sentinel_defense_lab/agents/` and consists of four modules that together implement a tool-calling agentic loop.

### provider.py -- LLM Provider Abstraction

Defines the `LLMProvider` protocol and two concrete implementations:

- **`OpenAICompatibleProvider`** -- Sends requests to any OpenAI-compatible `/v1/chat/completions` endpoint via `httpx`. Supports configurable `base_url`, `api_key`, `model`, and `temperature`. Handles tool call parsing from the response `choices[0].message.tool_calls` array. Tracks token usage from the response `usage` object.
- **`MockProvider`** -- A deterministic simulation provider used for local development and testing. Follows the same multi-step conversation flow a real LLM would: (1) call `read_target_profile`, (2) call `analyze_security_surface` for relevant areas, (3) call `submit_finding` for each identified gap based on connection detail heuristics, (4) return a final text summary. The mock provider inspects the system prompt for attack simulation and layered defense supplements to produce mode-appropriate findings.

Supporting data structures defined in this module:

| Type | Purpose |
|---|---|
| `ToolSpec` | Describes a tool's name, description, and JSON Schema parameters; converts to OpenAI function-calling format via `to_openai_dict()`. |
| `ToolCall` | Represents a single tool invocation with `call_id`, `tool_name`, and `arguments`. |
| `ChatMessage` | Represents a message in the conversation (system, user, assistant, or tool role). Supports serialization to the OpenAI message format. |
| `ProviderResponse` | Wraps the LLM response: optional `content`, list of `ToolCall` objects, `finish_reason`, and `usage` token counts. |

The provider selection logic in `RunCoordinator._run_agents()` checks `settings.llm_provider`: if it equals `"openai"` and an API key is configured, it instantiates `OpenAICompatibleProvider`; otherwise, it falls back to `MockProvider`.

### tools.py -- Tool Registry

`ToolRegistry` manages the set of tools available to each agent. It holds a `context` dictionary (populated with the target profile data) and exposes four built-in tools:

| Tool | Arguments | Description |
|---|---|---|
| `read_target_profile` | (none) | Returns the full target profile as JSON: `display_name`, `endpoint`, `target_kind`, `is_lab_environment`, `allowlisted`, `connection_details`, `notes`. |
| `analyze_security_surface` | `area` (string, one of 12 predefined areas) | Extracts and returns relevant keys from `connection_details` for the requested security area. Returns `data`, `keys_present`, and `keys_missing`. |
| `submit_finding` | `title`, `description`, `severity`, `confidence`, `layer`, `affected_surface`, `recommendation`, `rationale`, `evidence_title`, `evidence_content` | Records a structured finding into the context's `findings` list and returns confirmation with the assigned ordinal. |
| `query_scenario_catalog` | (none) | Retrieves the `scenario_catalog` array from connection details for attack-defense lab mode. |

The 12 security surface areas available to `analyze_security_surface` are: `admin_exposure`, `backup_recovery`, `break_glass`, `browser_security`, `container_security`, `encryption_at_rest`, `logging`, `mfa_coverage`, `privilege_management`, `scenario_catalog`, `secrets_handling`, `supply_chain`.

Each area maps to specific keys in the target's `connection_details` dictionary via the `AREA_KEY_MAP` constant.

### prompts.py -- System Prompt Construction

Defines per-role base prompts and optional supplements:

- **`SITE_AGENT_PROMPT`** -- Instructs SiteAgent to evaluate web exposure, admin paths, browser security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options), WAF configuration, session management, authentication flows, and TLS.
- **`APP_AGENT_PROMPT`** -- Instructs AppAgent to evaluate SBOM completeness, dependency pinning, container security posture, secrets scanning, egress controls, and CI/CD pipeline integrity.
- **`DB_AGENT_PROMPT`** -- Instructs DbAgent to evaluate encryption at rest, backup/restore evidence, privileged role inventory, row-level security, secrets rotation, and database listener exposure.
- **`POLICY_AGENT_PROMPT`** -- Instructs PolicyAgent to evaluate MFA coverage, logging/detection completeness, break-glass documentation, incident response ownership, and policy alignment.

Two supplemental prompt segments are appended based on profile configuration:

- **`ATTACK_SIMULATION_SUPPLEMENT`** -- Appended when `include_attack_simulation=True`. Directs the agent to query the scenario catalog, evaluate detection/containment/recovery for each scenario, and map scenario steps to defensive controls.
- **`LAYERED_VIEW_SUPPLEMENT`** -- Appended when `include_layered_view=True`. Directs the agent to tag findings by defense layer, identify cross-layer dependencies, recommend named owners per layer, and highlight layers lacking both preventive and detective controls.

The `build_system_prompt(role, include_attack_simulation, include_layered_view)` function composes the final prompt by concatenating the base prompt with applicable supplements.

### runtime.py -- Agent Execution Loop

`AgentRunner` implements the core agentic loop:

1. Initializes the conversation with a system message (the composed prompt) and a user message (the initial assessment context describing the target).
2. Iterates up to `max_steps` (default 40, configurable via `SDL_AGENT_MAX_STEPS`):
   - Calls `provider.chat_completion()` with the current messages and tool specs.
   - If the response contains no tool calls, records a `final_answer` step and exits.
   - If the response contains tool calls, records each as a `tool_call` step, executes it through `ToolRegistry.execute()`, records the result as a `tool_result` step, and appends the tool result message to the conversation.
3. After the loop, collects all findings from the `ToolRegistry.context["findings"]` list and builds a summary.
4. Returns an `AgentResult` containing: `agent_role`, `steps` (list of `AgentStep`), `findings` (list of `AgentFinding`), `summary`, `total_steps`, and `total_tokens`.

Key data structures:

| Type | Fields |
|---|---|
| `AgentStep` | `step_number`, `action` (`tool_call` / `tool_result` / `final_answer`), `tool_name`, `tool_input`, `tool_output`, `content` |
| `AgentFinding` | `title`, `description`, `severity`, `confidence`, `layer`, `affected_surface`, `recommendation`, `rationale`, `evidence_title`, `evidence_content` |
| `AgentResult` | `agent_role`, `steps`, `findings`, `summary`, `total_steps`, `total_tokens` |

---

## RunCoordinator Flow

`RunCoordinator` is the central execution engine. It is instantiated at application startup with a SQLAlchemy `sessionmaker` and a configurable `max_parallel_runs` worker pool (`ThreadPoolExecutor`).

### Execution Sequence

When `POST /api/runs` is called:

1. The API handler creates a `RunORM` record in `QUEUED` status, appends a `run_requested` audit event, commits, and calls `run_coordinator.launch(run_id)`.
2. `launch()` submits `_execute_run(run_id)` to the run-level `ThreadPoolExecutor`.
3. Inside `_execute_run()`:
   - Atomically transitions the run from `QUEUED` to `RUNNING` via an `UPDATE ... WHERE status = 'queued'` statement, setting `started_at`.
   - Loads the full run with all relationships (asset, lab target, profile, findings, events, defense plan).
   - Appends `run_started` audit event with mode, agent count, frameworks, and LLM provider metadata.

4. **Guardrail enforcement** (`_enforce_guardrails()`):
   - Checks `target.is_lab_environment == True`.
   - Checks `target.allowlisted == True`.
   - Checks that `target.endpoint` does not contain any of the blocked patterns: `"prod"`, `"production"`, `"live"`, `"corp"`, `"aws.com"`.
   - If `profile.include_attack_simulation == True`, checks that `connection_details.scenario_catalog` is non-empty.
   - On any failure, raises `GuardrailViolation`, which is caught to set the run status to `BLOCKED`.

5. **Agent dispatch and execution** (`_run_agents()`):
   - Selects up to `requested_agents` roles from the ordered list `["SiteAgent", "AppAgent", "DbAgent", "PolicyAgent"]`.
   - Appends an `agent_dispatched` audit event for each role.
   - Builds the target context dictionary and an initial assessment prompt.
   - Creates a second `ThreadPoolExecutor` scoped to the run, with `max_workers` equal to the number of agent roles.
   - Each agent is executed in parallel: the coordinator instantiates an `LLMProvider` (mock or OpenAI), a `ToolRegistry` with target context, builds the system prompt via `build_system_prompt()`, and runs `AgentRunner.run()`.
   - Collects all `AgentResult` objects after all futures complete.
   - Appends an `agent_completed` audit event per role, including `finding_count`, `highest_severity`, `total_steps`, `total_tokens`, `summary`, and the full `steps` array (tool outputs truncated to 2000 characters).

6. **Finding persistence**:
   - Iterates through draft findings in role order with sequential ordinals.
   - Creates `FindingORM`, `EvidenceItemORM`, and `ControlMappingORM` records.
   - Control mappings are sourced from the `controls_for_layer()` function, which looks up pre-defined `ControlTemplate` entries by defense layer, optionally filtered to the profile's `control_frameworks`.
   - Appends a `finding_recorded` audit event for each finding.

7. **Defense plan synthesis**:
   - Computes `overall_risk` from findings (critical > high > medium > low).
   - Calls `build_defense_plan_payload()` to produce a structured plan with: `executive_summary`, `generated_by_version`, `generated_at`, `mode`, `agent_roles`, `capabilities`, `actions` (deduplicated and severity-sorted), `findings_by_layer`, `frameworks`, and `supported_report_formats`.
   - Calls `build_markdown_report()` to render the full Markdown report text.
   - Creates the `DefensePlanORM` record.
   - Appends `defense_plan_generated` and `run_completed` audit events.
   - Sets the run status to `COMPLETED`.

8. **Error handling**:
   - `GuardrailViolation` sets status to `BLOCKED`, `guardrail_status` to `"blocked"`, and appends a `run_blocked` audit event.
   - All other exceptions set status to `FAILED`, `guardrail_status` to `"error"`, and append a `run_failed` audit event.

### Role-to-Layer Mapping

Each agent role has a default defense layer used as a fallback when the agent does not specify one:

| Role | Default Layer |
|---|---|
| `SiteAgent` | `application` |
| `AppAgent` | `endpoint` |
| `DbAgent` | `database` |
| `PolicyAgent` | `monitoring` |

---

## Data Model Overview

All entities are SQLAlchemy ORM models backed by UUID primary keys (36-character strings).

### Asset

Represents a top-level lab asset such as a web site, a program/service, or a database.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `name` | `String(120)` | Not null |
| `asset_type` | `Enum(AssetType)` | One of `site`, `program`, `database` |
| `owner` | `String(120)` | Not null |
| `criticality` | `String(30)` | Default `"medium"` |
| `environment` | `String(30)` | Default `"lab"` |
| `summary` | `Text` | Not null |
| `created_at` | `DateTime(tz)` | UTC timestamp |

Relationships: has many `LabTarget`, has many `Run`.

### LabTarget

An approved lab fixture associated with an asset. Contains the endpoint, metadata flags used by guardrails, and a `connection_details` JSON object that provides the data surface for agent analysis.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `asset_id` | `String(36)` | Foreign key to `assets.id` |
| `target_kind` | `Enum(AssetType)` | Mirrors the parent asset type |
| `display_name` | `String(120)` | Not null |
| `endpoint` | `String(255)` | Not null |
| `is_lab_environment` | `Boolean` | Default `True`; guardrail check |
| `allowlisted` | `Boolean` | Default `True`; guardrail check |
| `connection_details` | `JSON` | Freeform metadata for agent tools |
| `notes` | `Text` | Default `""` |
| `created_at` | `DateTime(tz)` | UTC timestamp |

### Run

A single assessment execution and its lifecycle state.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `asset_id` | `String(36)` | Foreign key to `assets.id` |
| `lab_target_id` | `String(36)` | Foreign key to `lab_targets.id` |
| `profile_id` | `String(36)` | Foreign key to `assessment_profiles.id` |
| `mode` | `Enum(AssessmentMode)` | One of `defense_planner`, `layered_defense`, `attack_defense_lab` |
| `status` | `Enum(RunStatus)` | One of `queued`, `running`, `completed`, `blocked`, `failed` |
| `requested_agents` | `Integer` | Capped by profile and global settings |
| `operator_notes` | `Text` | Default `""` |
| `summary` | `Text` | Set to executive summary on completion |
| `overall_risk` | `String(20)` | Computed from findings: `low`, `medium`, `high`, `critical` |
| `guardrail_status` | `String(40)` | One of `pending`, `passed`, `blocked`, `error` |
| `created_at` | `DateTime(tz)` | UTC timestamp |
| `started_at` | `DateTime(tz)` | Nullable; set when execution begins |
| `completed_at` | `DateTime(tz)` | Nullable; set on completion, block, or failure |

Relationships: belongs to `Asset`, belongs to `LabTarget`, belongs to `AssessmentProfile`, has many `Finding`, has one optional `DefensePlan`, has many `RunEvent`, has many `EvidenceItem`.

### Finding

A normalized security finding produced by an agent during a run.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `run_id` | `String(36)` | Foreign key to `runs.id` |
| `ordinal` | `Integer` | Unique within run; sequential assignment |
| `agent_role` | `String(60)` | The agent that produced the finding |
| `title` | `String(160)` | Short finding title |
| `description` | `Text` | Detailed description of the gap |
| `severity` | `Enum(Severity)` | One of `low`, `medium`, `high`, `critical` |
| `confidence` | `String(20)` | Default `"medium"` |
| `layer` | `Enum(DefenseLayer)` | One of eight defense layers |
| `affected_surface` | `String(80)` | Specific surface area affected |
| `recommendation` | `Text` | Actionable remediation guidance |
| `rationale` | `Text` | Why the finding matters for defense posture |
| `created_at` | `DateTime(tz)` | UTC timestamp |

Unique constraint: `(run_id, ordinal)`.

Relationships: belongs to `Run`, has many `EvidenceItem`, has many `ControlMapping`.

### EvidenceItem

Supporting evidence attached to a finding.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `run_id` | `String(36)` | Foreign key to `runs.id` |
| `finding_id` | `String(36)` | Foreign key to `findings.id` |
| `source_type` | `String(50)` | E.g., `"agent_analysis"` |
| `title` | `String(160)` | Evidence title |
| `content` | `Text` | Evidence content body |
| `content_type` | `String(40)` | Default `"text/plain"` |
| `extra` | `JSON` | Additional metadata |
| `created_at` | `DateTime(tz)` | UTC timestamp |

### ControlMapping

Maps a finding to a specific control within a recognized security framework.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `finding_id` | `String(36)` | Foreign key to `findings.id` |
| `framework` | `String(40)` | E.g., `"NIST CSF"`, `"CIS Controls"`, `"OWASP ASVS"` |
| `control_id` | `String(60)` | E.g., `"PR.AA-05"`, `"16.7"`, `"V14.4"` |
| `title` | `String(160)` | Control title |
| `description` | `Text` | Control description |
| `priority` | `String(20)` | Default `"medium"` |

### DefensePlan

The synthesized output of a completed run.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `run_id` | `String(36)` | Foreign key to `runs.id`; unique |
| `executive_summary` | `Text` | One-line summary for dashboards |
| `markdown` | `Text` | Full Markdown report text |
| `plan_json` | `JSON` | Structured plan payload (see Report Generation Pipeline) |
| `created_at` | `DateTime(tz)` | UTC timestamp |

### RunEvent

An append-only, hash-linked audit event recording a state transition or significant action during a run.

| Column | Type | Constraints |
|---|---|---|
| `id` | `String(36)` | Primary key, UUID |
| `run_id` | `String(36)` | Foreign key to `runs.id` |
| `position` | `Integer` | Sequential within run; starts at 0 |
| `event_type` | `String(80)` | E.g., `run_requested`, `guardrails_passed`, `agent_completed` |
| `actor` | `String(80)` | E.g., `"operator"`, `"RunCoordinator"`, `"SiteAgent"` |
| `payload` | `JSON` | Event-specific data |
| `prev_hash` | `String(64)` | SHA-256 hash of the previous event (or 64 zeros for position 0) |
| `event_hash` | `String(64)` | SHA-256 hash of this event |
| `created_at` | `DateTime(tz)` | UTC timestamp |

Unique constraint: `(run_id, position)`.

---

## Audit Ledger

The `AuditLedger` class (`services/audit.py`) implements a hash-linked, append-only event log for every run. Each event's hash is computed as SHA-256 over a deterministic JSON representation of:

```json
{
  "run_id": "<uuid>",
  "position": <int>,
  "event_type": "<string>",
  "actor": "<string>",
  "payload": { ... },
  "prev_hash": "<64-char hex>"
}
```

The JSON is serialized with `sort_keys=True` and compact separators `(",", ":")`. The first event in a run uses a `prev_hash` of 64 zero characters. This chain structure ensures that any modification to an earlier event invalidates all subsequent hashes, providing a tamper-evident execution trail.

### Event Types

The following event types are emitted during a run's lifecycle:

| Event Type | Actor | When |
|---|---|---|
| `run_requested` | `operator` | Run is queued via the API |
| `run_started` | `RunCoordinator` | Run transitions from `queued` to `running` |
| `guardrails_passed` | `RunCoordinator` | All guardrail checks pass |
| `agent_dispatched` | `<AgentRole>` | An agent role is dispatched for execution |
| `agent_completed` | `<AgentRole>` | An agent finishes; payload includes steps, findings, tokens |
| `finding_recorded` | `<AgentRole>` | A finding is persisted to the database |
| `defense_plan_generated` | `ReportBuilder` | The defense plan is synthesized |
| `run_completed` | `RunCoordinator` | Run finishes successfully |
| `run_blocked` | `GuardrailEngine` | Guardrail violation blocks the run |
| `run_failed` | `RunCoordinator` | Unexpected error terminates the run |

---

## Report Generation Pipeline

Report generation is handled by `services/reports.py` and proceeds in three stages:

### 1. Defense Plan Payload Construction (`build_defense_plan_payload`)

Produces a structured dictionary containing:

- `executive_summary` -- A one-line summary: asset name, mode, finding count, and overall risk.
- `generated_by_version` -- The application version (`1.0.0`).
- `generated_at` -- ISO-8601 timestamp.
- `mode` -- The assessment mode value.
- `agent_roles` -- Ordered list of agent roles that participated.
- `capabilities` -- `include_attack_simulation` and `include_layered_view` flags.
- `actions` -- Deduplicated, severity-sorted list of `PlanAction` objects, each with: `title`, `layer`, `priority` (`immediate` / `next_sprint` / `roadmap`), `recommendation`, and `owner_hint` (derived from the defense layer).
- `findings_by_layer` -- Count of findings per defense layer.
- `frameworks` -- Control frameworks from the assessment profile.
- `supported_report_formats` -- `["markdown", "json", "pdf"]`.

### 2. Markdown Report Rendering (`build_markdown_report`)

Renders a full Markdown document with sections:

- **Summary** -- Executive summary, mode, version, status, agent count, guardrail status, agent roles, simulation and layered view flags.
- **Prioritized Actions** -- Numbered list with priority level, title, owner, layer, and recommendation.
- **Findings** -- Each finding with ordinal, title, severity, layer, agent, surface, description, recommendation, evidence items, and control mappings.
- **Audit Trail** -- Chronological event log with position, type, actor, and truncated hash.

### 3. PDF Report Generation (`build_pdf_report`)

Converts the Markdown report to PDF using ReportLab. Renders headings (`#`, `##`, `###`) as styled paragraphs and body text with XML-safe escaping. Produces an A4-sized document.

### Export Formats

| Format | Content-Type | Description |
|---|---|---|
| `markdown` | `text/markdown` | Raw Markdown text for review and version control |
| `json` | `application/json` | Structured JSON with run summary, asset, profile, findings, and plan |
| `pdf` | `application/pdf` | Human-readable A4 document for review circulation |

---

## Concurrency Model

Sentinel Defense Lab uses two tiers of `ThreadPoolExecutor` for parallel execution:

### Run-Level Concurrency

`RunCoordinator.__init__()` creates a `ThreadPoolExecutor` with `max_workers` equal to `settings.max_parallel_runs` (default 4, configurable via `SDL_MAX_PARALLEL_RUNS`). Each call to `launch(run_id)` submits `_execute_run` to this pool. Thread names are prefixed with `sdl-run`.

### Agent-Level Concurrency

Within `_run_agents()`, a second `ThreadPoolExecutor` is created with `max_workers` equal to the number of agent roles for the current run (up to 4). This pool is scoped to the run and is torn down after all agent futures complete. Each agent runs independently with its own `LLMProvider` instance and `ToolRegistry`.

### Shutdown

`RunCoordinator.shutdown()` is called during FastAPI lifespan teardown. It calls `self._executor.shutdown(wait=False, cancel_futures=True)` to cancel pending runs and avoid blocking the shutdown sequence.

---

## Provider Abstraction Layer

The LLM provider abstraction is defined by the `LLMProvider` protocol in `agents/provider.py`:

```python
class LLMProvider(Protocol):
    def chat_completion(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        temperature: float = 0.2,
    ) -> ProviderResponse: ...
```

This protocol allows any provider to be used as long as it accepts a list of chat messages and optional tool specifications, and returns a `ProviderResponse`. The protocol is decorated with `@runtime_checkable` for isinstance-based validation.

### OpenAICompatibleProvider

- Accepts `base_url`, `api_key`, and `model` at construction.
- Uses `httpx.Client` with a 120-second timeout.
- Posts to `{base_url}/v1/chat/completions` with the standard OpenAI request format.
- Handles `httpx.HTTPStatusError` and `httpx.RequestError` with descriptive `RuntimeError` messages.
- Parses the response into `ProviderResponse`, extracting content, tool calls (with JSON argument deserialization), finish reason, and token usage.

### MockProvider

- Accepts `role` at construction and simulates a deterministic multi-step conversation.
- Step determination is based on which tool results are already present in the message history.
- Produces findings by evaluating `_FINDING_TEMPLATES` against the target's `connection_details` values.
- Conditionally adds attack simulation and layered defense findings based on system prompt content inspection.
- Tracks cumulative token counts for realistic `usage` reporting in test and development scenarios.

### Configuration

Provider selection is controlled by two environment variables:

| Variable | Default | Description |
|---|---|---|
| `SDL_LLM_PROVIDER` | `"mock"` | `"mock"` or `"openai"` |
| `SDL_LLM_API_KEY` | `""` | Required when `llm_provider` is `"openai"` |
| `SDL_LLM_BASE_URL` | `"https://api.openai.com"` | Base URL for the OpenAI-compatible endpoint |
| `SDL_LLM_MODEL` | `"gpt-4o-mini"` | Model identifier passed to the provider |
| `SDL_AGENT_MAX_STEPS` | `40` | Maximum agent loop iterations per agent |
| `SDL_AGENT_TEMPERATURE` | `0.2` | Sampling temperature for LLM calls |

---

## Persistence Strategy

- **SQLite** is the default local store. The database file is created at `data/sentinel-defense-lab.db` relative to the repository root. SQLite foreign keys are enabled via a `PRAGMA foreign_keys=ON` connection event. The `check_same_thread=False` argument is set to support multi-threaded access from the run executor.
- **PostgreSQL** is supported for the Docker Compose stack. The connection string uses the `psycopg` driver (`postgresql+psycopg://`). PostgreSQL 16 (Alpine) is the tested image.
- **SQLAlchemy** provides the common persistence layer across both backends. The `SessionLocal` sessionmaker is configured with `autoflush=False`, `autocommit=False`, and `expire_on_commit=False`. The `configure_database()` function allows runtime database URL changes (used in tests).

---

## Frontend Responsibilities

The React frontend (`frontend/src/`) provides:

- **Dashboard** -- Displays metric cards (assets, profiles, active runs, high-risk findings), recent run summaries, risk distribution breakdown, and active guardrail configuration.
- **Asset registration** -- Form for creating lab-scoped assets with associated lab targets and connection details.
- **Run creation** -- Mode-aware profile selection, agent count configuration, and operator notes.
- **Run detail view** -- Timeline of audit events, findings list with severity and layer badges, evidence and control mapping review.
- **Defense plan preview** -- Executive summary, prioritized action list, and export controls.
- **Report export** -- Download in Markdown, JSON, or PDF format.
- **Settings view** -- Displays effective API settings, blocked endpoint patterns, and guardrail visibility.

Reusable UI components include `MetricCard`, `SectionCard`, `SeverityBadge`, and `StatusBadge`.
