# Sentinel Defense Lab

**Release 1.0.0** | **Team JRTI** | Lab-scoped AI agentic security assessment and defense planning platform

---

## Overview

Sentinel Defense Lab is a lab-only security assessment and defense-planning platform for sites, programs, and databases. It combines a FastAPI backend, a React operator console, a multi-agent orchestration layer built on the ReAct (Reason-Act-Observe) paradigm, and exportable reporting so teams can review layered defensive posture before changes approach production-adjacent environments.

At its core, each assessment run dispatches up to four specialized AI agents -- SiteAgent, AppAgent, DbAgent, and PolicyAgent -- that independently reason about a target's security surface through iterative tool calls. Each agent reads the target profile, analyzes specific security areas, submits structured findings with evidence, and produces a final summary. The orchestration layer collects these findings, maps them to established control frameworks (NIST CSF, CIS Controls, OWASP ASVS), and synthesizes an actionable defense plan in Markdown, JSON, and PDF formats.

The repository is intentionally constrained to approved lab targets and scenario fixtures. It is built for defensive preparation, remediation planning, control mapping, and auditability. It is not designed for real-world attack automation. Every run step is preserved in an append-only hash-linked audit trail, and guardrails enforce that only explicitly lab-scoped, allowlisted targets can be assessed.

## Design Philosophy

**Provider abstraction over vendor lock-in.** The agent system defines an `LLMProvider` protocol that any chat completions backend can satisfy. The included `OpenAICompatibleProvider` works with OpenAI, Azure OpenAI, Ollama, vLLM, and any endpoint that implements the OpenAI chat completions contract. A deterministic `MockProvider` ships as the default, enabling development, testing, and demonstrations without an API key. Swapping providers requires only an environment variable change; no code modifications are needed.

**Lab isolation as a first-class constraint.** Every target must be explicitly marked as a lab environment and added to an approved allowlist. Endpoint URLs are pattern-matched against blocked tokens (`prod`, `production`, `live`, `corp`, `aws.com`) and rejected before any agent executes. Attack simulation mode additionally requires a scenario catalog and isolated fixture metadata. These guardrails exist as a safety layer, not a substitute for change governance.

**Audit trail for accountability.** The `AuditLedger` records every lifecycle event -- run start, guardrail pass, agent dispatch, agent completion (with full step traces and token counts), finding submission, defense plan generation, and run completion or failure. This append-only event stream supports post-run review and tamper-evident record keeping.

**Control framework mapping for actionable output.** Findings are not standalone. Each finding is mapped to relevant controls from NIST CSF (2.0-aligned), CIS Controls (v8-aligned), and OWASP ASVS (4.0.3-aligned) based on the affected defense layer. The output is a defense plan that engineering and security teams can execute, not a raw vulnerability dump.

## Architecture

```mermaid
flowchart LR
    ReactUi["React UI"] --> FastApiApi["FastAPI API"]
    FastApiApi --> RunCoordinator["RunCoordinator"]
    RunCoordinator --> AgentPool["AgentPool (max4)"]
    AgentPool --> AgentRunner1["AgentRunner\n(SiteAgent)"]
    AgentPool --> AgentRunner2["AgentRunner\n(AppAgent)"]
    AgentPool --> AgentRunner3["AgentRunner\n(DbAgent)"]
    AgentPool --> AgentRunner4["AgentRunner\n(PolicyAgent)"]
    AgentRunner1 --> LLMProvider["LLMProvider\n(mock / openai)"]
    AgentRunner1 --> ToolRegistry["ToolRegistry"]
    ToolRegistry --> ReadProfile["read_target_profile"]
    ToolRegistry --> AnalyzeSurface["analyze_security_surface"]
    ToolRegistry --> SubmitFinding["submit_finding"]
    ToolRegistry --> QueryCatalog["query_scenario_catalog"]
    RunCoordinator --> AuditLedger["AuditLedger"]
    RunCoordinator --> ReportBuilder["ReportBuilder"]
    ReportBuilder --> ReactUi
```

### Execution Flow

1. An operator selects an approved asset and an assessment profile through the React dashboard.
2. The API creates a `Run` in `QUEUED` status.
3. `RunCoordinator` transitions the run to `RUNNING` and validates guardrails (lab environment flag, allowlist membership, endpoint pattern check, scenario catalog presence for attack simulation mode).
4. Up to four `AgentRunner` instances execute in parallel via a `ThreadPoolExecutor`, each with its own `LLMProvider` instance, `ToolRegistry` (seeded with the target context), and role-specific system prompt.
5. Each agent follows a ReAct loop: `read_target_profile` -> `analyze_security_surface` (one or more areas) -> `submit_finding` (one per identified gap) -> final text summary.
6. Findings, evidence items, control mappings, agent step traces (including tool inputs and outputs), and audit events are persisted to the database.
7. A synthesized defense plan is generated with an executive summary, prioritized remediation actions, and per-framework control mappings, then exported on demand.

## Agent System

### Provider Abstraction

The provider layer is defined in `agents/provider.py` and centers on the `LLMProvider` protocol:

```python
@runtime_checkable
class LLMProvider(Protocol):
    def chat_completion(
        self,
        messages: list[ChatMessage],
        tools: list[ToolSpec] | None = None,
        temperature: float = 0.2,
    ) -> ProviderResponse: ...
```

Two implementations ship with the repository:

- **`OpenAICompatibleProvider`**: Uses `httpx` to call any OpenAI-compatible `/v1/chat/completions` endpoint. Handles tool call serialization (converting `ToolSpec` to OpenAI function-calling format), response parsing (extracting `ToolCall` objects and usage statistics), and error handling for HTTP status and request failures. Configured via `SDL_LLM_BASE_URL`, `SDL_LLM_API_KEY`, and `SDL_LLM_MODEL`.

- **`MockProvider`**: A deterministic provider that simulates multi-step agentic conversations without any external API call. It tracks conversation state by inspecting the message history and progresses through four phases: (1) emit a `read_target_profile` tool call, (2) emit `analyze_security_surface` calls for areas relevant to the agent's role and the target's connection details, (3) emit `submit_finding` calls using role-specific finding templates that evaluate conditions against the target metadata, and (4) return a final text summary. The mock also responds to mode-specific supplements -- producing attack simulation findings when the system prompt includes the attack simulation supplement, and layered defense owner-mapping findings when the layered view supplement is active.

### Tool System

The `ToolRegistry` class in `agents/tools.py` manages tool registration, spec generation, and execution. Each tool is defined by a `ToolSpec` (name, description, JSON Schema parameters) and a handler function. The registry ships with four built-in tools:

| Tool | Parameters | Description |
|---|---|---|
| `read_target_profile` | (none) | Returns the full target profile from the registry context: display name, endpoint, target kind, lab environment flag, allowlist status, connection details, and operator notes. |
| `analyze_security_surface` | `area` (enum of 12 security areas) | Extracts configuration data from the target's connection details for the requested area. Returns present keys with values, missing keys, and the area identifier. |
| `submit_finding` | `title`, `description`, `severity`, `confidence`, `layer`, `affected_surface`, `recommendation`, `rationale`, `evidence_title`, `evidence_content` | Records a structured security finding into the registry context. Severity is one of `low`, `medium`, `high`, `critical`. Layer is one of `people`, `endpoint`, `application`, `network`, `database`, `secrets`, `monitoring`, `resilience`. |
| `query_scenario_catalog` | (none) | Retrieves the scenario catalog from the target's connection details. Used in attack-defense lab mode to enumerate available simulation scenarios. |

The `ToolSpec.to_openai_dict()` method serializes each tool into the OpenAI function-calling format, allowing the same tool definitions to work with both the mock provider and any OpenAI-compatible endpoint.

### System Prompts

System prompts are defined in `agents/prompts.py` and are composed at runtime by `build_system_prompt()`. Each agent role has a dedicated base prompt that specifies:

- The agent's identity and area of expertise
- The expected tool-calling sequence (`read_target_profile` -> `analyze_security_surface` -> `submit_finding`)
- The specific security areas to analyze (role-dependent)
- Output expectations (severity, defense layer, recommendation, evidence grounding)
- Constraints (no speculation beyond tool-returned data, professional tone)

Two optional supplements are appended based on the assessment profile:

- **Attack Simulation Supplement** (`ATTACK_SIMULATION_SUPPLEMENT`): Instructs agents to query the scenario catalog, evaluate detection/containment/recovery for each scenario, map scenario steps to responsible owners, and assess telemetry sufficiency for post-exercise reconstruction.
- **Layered View Supplement** (`LAYERED_VIEW_SUPPLEMENT`): Instructs agents to tag findings with primary and secondary defense layers, identify cross-layer dependencies, recommend named owners and review cadences, and highlight layers lacking both preventive and detective controls.

The four role prompts are:

| Role | Focus Areas |
|---|---|
| `SiteAgent` | Web exposure, admin path isolation, browser security headers (CSP, HSTS, X-Frame-Options), WAF configuration, session management, TLS chain validity |
| `AppAgent` | SBOM completeness, dependency pinning, container security (root user, image provenance, read-only filesystem), secrets scanning, egress controls, CI/CD pipeline integrity |
| `DbAgent` | Encryption at rest and key ownership, backup and restore validation, privileged role inventory, row-level security, secrets rotation, listener binding |
| `PolicyAgent` | MFA coverage for privileged access, logging and detection pipeline completeness, break-glass procedure documentation, cross-layer incident response ownership, framework alignment |

### Runtime (AgentRunner)

The `AgentRunner` class in `agents/runtime.py` implements the ReAct loop. It maintains a message list initialized with the system prompt and an initial context message describing the assessment target. On each iteration:

1. Call `provider.chat_completion()` with the current message history and available tool specs.
2. Accumulate token usage from `ProviderResponse.usage`.
3. If the response contains no tool calls, record a `final_answer` step and break.
4. If the response contains tool calls, append the assistant message, then for each tool call: record a `tool_call` step (with tool name and input), execute the tool via `ToolRegistry.execute()`, record a `tool_result` step (with tool output), and append the tool result as a `tool` message.
5. If the step counter reaches `max_steps` (default 40), log a warning and break.

After the loop, the runner collects findings from the `ToolRegistry` context (populated by `submit_finding` calls) into `AgentFinding` dataclasses and builds a summary string with finding count, severity breakdown, and the final answer content (truncated to 500 characters).

The returned `AgentResult` contains: the agent role, the full step trace, the list of structured findings, the summary, the total step count, and the total token count.

### Mock Provider Conversation Simulation

The `MockProvider` follows a deterministic state machine that mirrors the tool-calling sequence a real LLM would produce:

1. **`read_profile`**: Emits a single `read_target_profile` call. Triggered when no profile result exists in the message history.
2. **`analyze`**: Parses the profile result to extract connection details, determines which security areas are relevant to the agent's role based on key presence in the connection details, and emits one `analyze_security_surface` call per relevant area. Falls back to the first configured area if no keys match.
3. **`submit_findings`**: Evaluates role-specific finding templates against the connection details. Each template has a key, a condition lambda, and a full finding payload. If the condition matches, a `submit_finding` call is emitted. Additional findings are generated for attack simulation and layered defense supplements. If no conditions match, a baseline validation finding is submitted.
4. **`final_summary`**: Returns a text response summarizing the finding count, ending the ReAct loop.

Token usage is simulated with deterministic counts per step phase.

## Operating Modes

| Mode | Purpose | Typical Use |
|---|---|---|
| `DefensePlannerMode` | Baseline hardening plan across exposure, identity, secrets, logging, and recovery | General defensive review |
| `LayeredDefenseMode` | Organize findings by defense layer and owner boundary; identify cross-layer gaps | Defense-in-depth and release readiness review |
| `AttackDefenseLabMode` | Scenario-driven lab simulation mapped to detective, preventive, and recovery controls | Approved lab exercises only (requires scenario catalog) |

## Safety Scope

**This repository is for:**

- Authorized lab simulations against explicitly scoped targets
- Control validation before release or review
- Defensive posture analysis and remediation planning
- Ownership mapping and accountability tracking
- Evidence collection for internal review

**This repository is not for:**

- Real-world attack automation
- Third-party targeting without authorization
- Bypass of identity, network, or application controls
- Destructive actions against live environments

Disclosure and supported-version policy: [`SECURITY.md`](SECURITY.md)

## Repository Layout

```text
sentinel-defense-lab/
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── backend/
│   ├── pyproject.toml
│   ├── src/sentinel_defense_lab/
│   │   ├── metadata.py          # Release metadata, catalogs, agent config defaults
│   │   ├── config.py            # Pydantic settings with SDL_* env prefix
│   │   ├── models.py            # SQLAlchemy ORM models
│   │   ├── agents/
│   │   │   ├── provider.py      # LLMProvider protocol, OpenAICompatibleProvider, MockProvider
│   │   │   ├── tools.py         # ToolRegistry with built-in security assessment tools
│   │   │   ├── prompts.py       # Role-specific system prompts and mode supplements
│   │   │   └── runtime.py       # AgentRunner ReAct loop and result dataclasses
│   │   ├── services/
│   │   │   ├── run_coordinator.py  # Run lifecycle, guardrails, parallel agent dispatch
│   │   │   ├── audit.py            # Append-only hash-linked audit ledger
│   │   │   ├── controls.py         # Control framework mapping logic
│   │   │   └── reports.py          # Defense plan and Markdown report generation
│   │   └── ...
│   └── tests/
├── frontend/
│   ├── src/
│   ├── e2e/
│   └── package.json
├── docs/
│   ├── api.md
│   ├── architecture.md
│   ├── deployment.md
│   └── modes.md
├── infra/
│   ├── docker-compose.yml
│   ├── backend.Dockerfile
│   ├── frontend.Dockerfile
│   └── frontend.nginx.conf
└── .github/workflows/ci.yml
```

## Quick Start

### Prerequisites

- Python 3.11+
- Node.js 22+
- npm
- Optional: Docker and Docker Compose for containerized local stacks

### 1. Start the backend

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/sentinel-defense-lab-api
```

Default API address: `http://127.0.0.1:8400`

By default, the backend starts with the `mock` provider. To use a real LLM:

```bash
export SDL_LLM_PROVIDER=openai
export SDL_LLM_API_KEY=sk-...
export SDL_LLM_BASE_URL=https://api.openai.com   # default; change for Azure, Ollama, vLLM
export SDL_LLM_MODEL=gpt-4o-mini                 # default model
```

### 2. Start the frontend

```bash
cd frontend
npm install
npm run dev
```

Default UI address: `http://127.0.0.1:5173`

### 3. Use the dashboard

The React operator console supports:

- Asset registration for approved lab targets
- Run creation with mode selection and up to four parallel agent roles
- Real-time run timeline with agent step traces
- Review of findings, evidence, and control mappings
- Export of defense plans in Markdown, JSON, and PDF
- Inspection of framework catalogs, agent role catalogs, and guardrail metadata

## Docker Compose

Local containerized development is available through [`infra/docker-compose.yml`](infra/docker-compose.yml):

```bash
cd infra
docker compose up --build
```

The compose stack starts:

- `postgres` on the internal network
- `api` on `http://127.0.0.1:8400`
- `frontend` on `http://127.0.0.1:4173`

More detail: [`docs/deployment.md`](docs/deployment.md)

## API Reference

### Core Service

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Health check |
| `GET` | `/api/version` | Version and release metadata |
| `GET` | `/api/settings` | Public application settings |
| `POST` | `/api/demo/reset` | Reset demo data (development and loopback-only by default) |

### Catalogs

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/catalog/modes` | Available operating modes |
| `GET` | `/api/catalog/frameworks` | Supported control frameworks with version and description |
| `GET` | `/api/catalog/agent-roles` | Agent role catalog with focus areas |

### Assets and Runs

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/assets` | List registered assets |
| `POST` | `/api/assets` | Register a new lab-scoped asset |
| `GET` | `/api/profiles` | List assessment profiles |
| `GET` | `/api/runs` | List all runs |
| `POST` | `/api/runs` | Create and queue a new run |
| `GET` | `/api/runs/{run_id}` | Retrieve run details with findings, evidence, and events |
| `GET` | `/api/runs/{run_id}/report?format=markdown\|json\|pdf` | Export defense plan report |

More detail: [`docs/api.md`](docs/api.md)

## Quality Gates

### Backend

```bash
cd backend
.venv/bin/ruff check .          # Linting (ruff)
.venv/bin/mypy src              # Static type checking (mypy)
.venv/bin/pytest                # Unit and integration tests (pytest)
.venv/bin/pip-audit --progress-spinner off   # Dependency vulnerability audit
```

### Frontend

```bash
cd frontend
npm run lint                    # ESLint
npm run test                    # Unit tests (Vitest)
npm run build                   # Production build (Vite)
npm audit --audit-level=high    # Dependency vulnerability audit
npm run test:e2e                # End-to-end tests (Playwright)
```

## Configuration Reference

All settings use the `SDL_` environment variable prefix and are managed by Pydantic Settings.

| Variable | Description | Default |
|---|---|---|
| `SDL_ENVIRONMENT` | Runtime environment identifier | `development` |
| `SDL_DATABASE_URL` | SQLAlchemy database URL | `sqlite:///data/sentinel-defense-lab.db` |
| `SDL_API_HOST` | API bind address | `127.0.0.1` |
| `SDL_API_PORT` | API bind port | `8400` |
| `SDL_ALLOW_DEMO_RESET` | Enable the `/api/demo/reset` endpoint | `true` |
| `SDL_DEMO_RESET_LOCAL_ONLY` | Restrict demo reset to loopback addresses | `true` |
| `SDL_FRONTEND_ORIGIN` | Comma-separated CORS origins | `http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:4173,http://localhost:4173` |
| `SDL_MAX_PARALLEL_AGENTS` | Maximum agents per run | `4` |
| `SDL_MAX_PARALLEL_RUNS` | Maximum concurrent runs | `4` |
| `SDL_DEMO_SEED_ENABLED` | Seed demo assets and targets on startup | `true` |
| `SDL_LLM_PROVIDER` | LLM provider backend (`mock` or `openai`) | `mock` |
| `SDL_LLM_API_KEY` | API key for the OpenAI-compatible provider | (empty) |
| `SDL_LLM_BASE_URL` | Base URL for the OpenAI-compatible endpoint | `https://api.openai.com` |
| `SDL_LLM_MODEL` | Model identifier for the OpenAI-compatible provider | `gpt-4o-mini` |
| `SDL_AGENT_MAX_STEPS` | Maximum ReAct loop steps per agent | `40` |
| `SDL_AGENT_TEMPERATURE` | Sampling temperature for LLM calls | `0.2` |

An `.env` file in the repository root is automatically loaded if present.

## Documentation Index

- [`docs/architecture.md`](docs/architecture.md): Backend, coordinator, persistence, and audit design
- [`docs/api.md`](docs/api.md): API endpoints, request shapes, and response contracts
- [`docs/modes.md`](docs/modes.md): Mode semantics, scope, and selection guidance
- [`docs/deployment.md`](docs/deployment.md): Local setup, environment variables, and compose deployment
- [`CHANGELOG.md`](CHANGELOG.md): Release notes

## Limitations

- The default `mock` provider simulates multi-step agentic conversations using deterministic logic and role-specific finding templates. It does not perform real security analysis. Switch to the `openai` provider with a valid API key to enable model-backed reasoning against target metadata.
- Guardrail enforcement uses endpoint pattern detection and explicit metadata flags. It is a safety layer intended to prevent accidental production targeting, not a substitute for organizational change governance or network-level isolation.
- The Docker Compose stack is intended for local development and review environments. It is not hardened for internet-facing deployment.
- Agent tool outputs are truncated to 2000 characters in audit event storage. Full tool output is available during the agent's ReAct loop but may be abbreviated in post-run inspection.
- The `query_scenario_catalog` tool returns scenario data from the target's connection details fixture. Scenarios are operator-defined, not dynamically generated.

## License

MIT
