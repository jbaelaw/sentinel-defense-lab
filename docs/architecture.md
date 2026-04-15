# Architecture

Version: `1.0.5` | Author: Team JRTI | Release series: `1.0`

---

## System Overview

Sentinel Defense Lab is a multi-agent security defense planning platform designed exclusively for lab-scoped environments. It enables operators to register approved lab assets (sites, programs, and databases), execute parallel agent-driven security assessments, and produce auditable defense plans with control-framework-aligned findings.

The system is composed of three principal layers:

- **FastAPI backend** -- Exposes a RESTful API that manages assets, lab targets, assessment profiles, runs, findings, evidence, control mappings, defense plans, and audit events. Persists all data through SQLAlchemy to either SQLite (default local) or PostgreSQL (Docker Compose).
- **React frontend** -- A single-page operator console that drives the workflow from asset registration through run creation, timeline review, findings triage, and report export. Built with React 19, TypeScript 6, and Vite 8.
- **RunCoordinator** -- The execution engine that orchestrates parallel assessment agents per run using a shared bounded thread pool, enforces guardrails, persists normalized findings, synthesizes defense plans, and maintains a tamper-evident audit ledger.

```mermaid
flowchart LR
    ReactUi["React UI"] --> FastApiApi["FastAPI API"]
    FastApiApi --> RunCoordinator["RunCoordinator"]
    RunCoordinator --> AgentPool["Shared AgentPool (ThreadPoolExecutor)"]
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

## v1.0.5 Improvements

### Shared Agent Pool

In prior versions, each run created its own per-run `ThreadPoolExecutor` for agent execution. In v1.0.5, the `RunCoordinator` creates a single shared `ThreadPoolExecutor` at initialization time (`self._agent_pool`), bounded by `settings.max_parallel_agents` (default 4, thread name prefix `sdl-agent`). All runs share this pool. This prevents unbounded thread creation when multiple runs execute concurrently and provides a global ceiling on parallel agent workers.

### Loop Safety

`AgentRunner.run()` now tracks an `exhausted` boolean flag. Inside the tool-call processing loop, before each tool call is dispatched, the runner checks whether `step_counter >= self._max_steps`. If the limit has been reached, `exhausted` is set to `True` and the inner loop breaks immediately. After the inner loop, if `exhausted` is true or `step_counter >= self._max_steps`, the outer loop also breaks. This prevents the agent from exceeding its step budget mid-batch when the provider returns multiple tool calls in a single response.

Provider call failures are caught with a bare `except Exception` that logs the error and breaks the loop, preventing a single provider failure from crashing the entire run.

### Defensive Parsing

v1.0.5 adds defensive parsing at multiple points in the agent pipeline:

- **`OpenAICompatibleProvider._parse_response()`** -- Tool call argument deserialization wraps `json.loads()` in a `try/except (json.JSONDecodeError, TypeError)` block. If parsing fails, the arguments default to an empty dictionary. An additional `isinstance(parsed_args, dict)` check guards against non-dict parsed values.
- **`MockProvider._parse_connection_details()`** -- Wraps `json.loads()` in `try/except (json.JSONDecodeError, TypeError)`. If the parsed result is not a `dict`, returns an empty dictionary. If the dict contains a `connection_details` key, extracts it; otherwise falls back to the top-level dict. Validates the extracted value is a `dict` before returning.
- **`ToolRegistry.execute()`** -- Catches `TypeError` (invalid arguments) and generic `Exception` (execution errors) separately, returning descriptive `ToolResult` objects with `is_error=True` rather than propagating exceptions.
- **`_severity_from_str()` and `_layer_from_str()`** in the `RunCoordinator` module -- Convert raw string values from agent findings into enum members. On `ValueError`, they fall back to `Severity.MEDIUM` and the role's default `DefenseLayer` respectively. This prevents malformed agent output from crashing the finding persistence pipeline.

---

## Agent System Architecture

The agent system lives under `sentinel_defense_lab/agents/` and consists of four modules that together implement a tool-calling agentic loop.

### provider.py -- LLM Provider Abstraction

Defines the `LLMProvider` protocol and two concrete implementations:

- **`OpenAICompatibleProvider`** -- Sends requests to any OpenAI-compatible `/v1/chat/completions` endpoint via `httpx`. Supports configurable `base_url`, `api_key`, `model`, and `temperature`. Handles tool call parsing from the response `choices[0].message.tool_calls` array with defensive JSON deserialization. Tracks token usage from the response `usage` object. Uses an `httpx.Client` with a 120-second timeout.
- **`MockProvider`** -- A deterministic simulation provider used for local development and testing. Follows the same multi-step conversation flow a real LLM would: (1) call `read_target_profile`, (2) call `analyze_security_surface` for relevant areas, (3) call `submit_finding` for each identified gap based on connection detail heuristics, (4) return a final text summary. The mock provider inspects the system prompt for attack simulation and layered defense supplements to produce mode-appropriate findings.

Supporting data structures defined in this module:

| Type | Purpose |
|---|---|
| `ToolSpec` | Describes a tool's name, description, and JSON Schema parameters; converts to OpenAI function-calling format via `to_openai_dict()`. |
| `ToolCall` | Represents a single tool invocation with `call_id`, `tool_name`, and `arguments`. |
| `ChatMessage` | Represents a message in the conversation (system, user, assistant, or tool role). Supports serialization to the OpenAI message format via `to_openai_dict()`. Carries optional `tool_calls`, `tool_call_id`, and `name` fields. |
| `ProviderResponse` | Wraps the LLM response: optional `content`, list of `ToolCall` objects, `finish_reason`, and `usage` token counts. |

The provider selection logic in `RunCoordinator._run_agents()` checks `settings.llm_provider`: if it equals `"openai"` and `settings.llm_api_key` is non-empty, it instantiates `OpenAICompatibleProvider`; otherwise, it falls back to `MockProvider`.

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

Tool execution is wrapped in error handling: `TypeError` returns an "Invalid arguments" error result, and any other `Exception` returns a "Tool execution error" result, both with `is_error=True`. Unknown tool names return an error result without raising.

### prompts.py -- System Prompt Construction

Defines per-role base prompts and optional supplements:

- **`SITE_AGENT_PROMPT`** -- Instructs SiteAgent to evaluate web exposure, admin paths, browser security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options), WAF configuration, session management, authentication flows, and TLS.
- **`APP_AGENT_PROMPT`** -- Instructs AppAgent to evaluate SBOM completeness, dependency pinning, container security posture, secrets scanning, egress controls, and CI/CD pipeline integrity.
- **`DB_AGENT_PROMPT`** -- Instructs DbAgent to evaluate encryption at rest, backup/restore evidence, privileged role inventory, row-level security, secrets rotation, and database listener exposure.
- **`POLICY_AGENT_PROMPT`** -- Instructs PolicyAgent to evaluate MFA coverage, logging/detection completeness, break-glass documentation, incident response ownership, and policy alignment.

Two supplemental prompt segments are appended based on profile configuration:

- **`ATTACK_SIMULATION_SUPPLEMENT`** -- Appended when `include_attack_simulation=True`. Directs the agent to query the scenario catalog, evaluate detection/containment/recovery for each scenario, and map scenario steps to defensive controls.
- **`LAYERED_VIEW_SUPPLEMENT`** -- Appended when `include_layered_view=True`. Directs the agent to tag findings by defense layer, identify cross-layer dependencies, recommend named owners per layer, and highlight layers lacking both preventive and detective controls.

The `build_system_prompt(role, include_attack_simulation, include_layered_view)` function composes the final prompt by concatenating the base prompt with applicable supplements. Raises `ValueError` if the role is not recognized.

### runtime.py -- Agent Execution Loop

`AgentRunner` implements the core agentic loop:

1. Initializes the conversation with a system message (the composed prompt) and a user message (the initial assessment context describing the target).
2. Iterates up to `max_steps` (default 40, configurable via `SDL_AGENT_MAX_STEPS`):
   - Calls `provider.chat_completion()` with the current messages and tool specs. Provider call failures are caught, logged, and cause the loop to break.
   - If the response contains no tool calls, records a `final_answer` step and exits.
   - If the response contains tool calls, appends the assistant message to the conversation, then for each tool call: checks `step_counter >= max_steps` and sets `exhausted = True` if exceeded; otherwise records a `tool_call` step, executes through `ToolRegistry.execute()`, records the `tool_result` step, and appends the tool result message to the conversation.
   - After processing all tool calls, if `exhausted` or `step_counter >= max_steps`, logs a warning and breaks.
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

`RunCoordinator` is the central execution engine. It is instantiated at application startup with a SQLAlchemy `sessionmaker` and a configurable `max_parallel_runs` worker pool. It also creates a shared agent-level `ThreadPoolExecutor` bounded by `settings.max_parallel_agents`.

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
   - Checks that `target.endpoint` does not contain (case-insensitive) any of the blocked patterns: `"prod"`, `"production"`, `"live"`, `"corp"`, `"aws.com"`.
   - If `profile.include_attack_simulation == True`, checks that `connection_details.scenario_catalog` is non-empty.
   - On any failure, raises `GuardrailViolation`, which is caught to set the run status to `BLOCKED`.

5. **Agent dispatch and execution** (`_run_agents()`):
   - Selects up to `requested_agents` roles from the ordered list `["SiteAgent", "AppAgent", "DbAgent", "PolicyAgent"]`.
   - Appends an `agent_dispatched` audit event for each role.
   - Builds the target context dictionary and an initial assessment prompt.
   - Submits each agent to the shared `_agent_pool` `ThreadPoolExecutor`. Each agent runs independently with its own `LLMProvider` instance and `ToolRegistry`.
   - The coordinator instantiates an `LLMProvider` (mock or OpenAI based on `settings.llm_provider` and `settings.llm_api_key`), a `ToolRegistry` with target context, builds the system prompt via `build_system_prompt()`, and runs `AgentRunner.run()`.
   - Collects all `AgentResult` objects after all futures complete.
   - Appends an `agent_completed` audit event per role, including `finding_count`, `highest_severity`, `total_steps`, `total_tokens`, `summary`, and the full `steps` array (tool outputs truncated to 2000 characters).

6. **Finding persistence**:
   - Iterates through draft findings in role order with sequential ordinals.
   - Converts raw severity and layer strings from agent output using `_severity_from_str()` (falls back to `Severity.MEDIUM`) and `_layer_from_str()` (falls back to the role's default `DefenseLayer`).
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

Each agent role has a default defense layer used as a fallback when the agent does not specify a valid one:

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

The ledger determines the next `position` by querying the most recent `RunEventORM` for the run (ordered by `position` descending, limit 1). If no prior event exists, position starts at 0. After computing the hash, the event is added to the session and flushed immediately.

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
- `generated_by_version` -- The application version (`1.0.5`).
- `generated_at` -- ISO-8601 timestamp from `run.completed_at`.
- `mode` -- The assessment mode value.
- `agent_roles` -- Ordered list of unique agent roles that participated, derived from finding order with duplicates removed.
- `capabilities` -- `include_attack_simulation` and `include_layered_view` flags from the profile.
- `actions` -- Deduplicated, severity-sorted list of `PlanAction` objects, each with: `title`, `layer`, `priority` (`immediate` / `next_sprint` / `roadmap`), `recommendation`, and `owner_hint` (derived from the defense layer). Deduplication key is `(layer, title, recommendation)`.
- `findings_by_layer` -- Count of findings per defense layer.
- `frameworks` -- Control frameworks from the assessment profile.
- `supported_report_formats` -- `["markdown", "json", "pdf"]`.

Priority mapping from severity: `critical` and `high` map to `immediate`; `medium` maps to `next_sprint`; `low` maps to `roadmap`.

### 2. Markdown Report Rendering (`build_markdown_report`)

Renders a full Markdown document with sections:

- **Summary** -- Executive summary, mode, version, status, agent count, guardrail status, agent roles, simulation and layered view flags.
- **Prioritized Actions** -- Numbered list with priority level, title, owner, layer, and recommendation.
- **Findings** -- Each finding with ordinal, title, severity, layer, agent, surface, description, recommendation, evidence items, and control mappings.
- **Audit Trail** -- Chronological event log with position, type, actor, and truncated hash (first 12 characters).

### 3. PDF Report Generation (`build_pdf_report`)

Converts the Markdown report to PDF using ReportLab. Renders headings (`#`, `##`, `###`) as styled paragraphs and body text with XML-safe escaping (backticks removed). Produces an A4-sized document.

### Export Formats

| Format | Content-Type | Description |
|---|---|---|
| `markdown` | `text/markdown` | Raw Markdown text for review and version control |
| `json` | `application/json` | Structured JSON with run summary, asset, profile, findings, and plan |
| `pdf` | `application/pdf` | Human-readable A4 document for review circulation |

---

## Concurrency Model

Sentinel Defense Lab uses two `ThreadPoolExecutor` instances for parallel execution, both created at `RunCoordinator` initialization time.

### Run-Level Concurrency

`RunCoordinator.__init__()` creates a `ThreadPoolExecutor` with `max_workers` equal to `max_parallel_runs` (default 4, configurable via `SDL_MAX_PARALLEL_RUNS`). Each call to `launch(run_id)` submits `_execute_run` to this pool. Thread names are prefixed with `sdl-run`.

### Agent-Level Concurrency (Shared Pool)

`RunCoordinator.__init__()` also creates a shared `ThreadPoolExecutor` with `max_workers` equal to `settings.max_parallel_agents` (default 4). Thread names are prefixed with `sdl-agent`. All runs share this single pool. When `_run_agents()` executes, it submits each agent as a future to `self._agent_pool` and collects results after all futures complete. Each agent runs independently with its own `LLMProvider` instance and `ToolRegistry`.

This shared pool design (introduced in v1.0.5) provides a global bound on agent concurrency. If two runs execute simultaneously, their agents compete for slots in the same bounded pool rather than each run spawning an unbounded number of threads.

### Shutdown

`RunCoordinator.shutdown()` is called during FastAPI lifespan teardown. It calls `shutdown(wait=False, cancel_futures=True)` on both the agent pool and the run executor, in that order, to cancel pending work and avoid blocking the shutdown sequence.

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
- Parses the response into `ProviderResponse`, extracting content, tool calls (with defensive JSON argument deserialization that falls back to empty dict on parse failure), finish reason, and token usage.
- If `choices` is empty, returns a fallback `ProviderResponse` with content `"Empty response from provider"` and zero token counts.

### MockProvider

- Accepts `role` at construction and simulates a deterministic multi-step conversation.
- Step determination is based on which tool results are already present in the message history.
- Produces findings by evaluating `_FINDING_TEMPLATES` against the target's `connection_details` values.
- Conditionally adds attack simulation and layered defense findings based on system prompt content inspection.
- Tracks cumulative token counts for realistic `usage` reporting in test and development scenarios.
- Uses defensive `_parse_connection_details()` that guards against malformed JSON and non-dict structures.

### Configuration

Provider selection is controlled by these environment variables:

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

- **SQLite** is the default local store. The database file is created at `data/sentinel-defense-lab.db` relative to the repository root. SQLite foreign keys are enabled via a `PRAGMA foreign_keys=ON` connection event. The `check_same_thread=False` argument is set to support multi-threaded access from the run executor and shared agent pool.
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
