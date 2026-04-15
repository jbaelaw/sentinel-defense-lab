# Sentinel Defense Lab

**Release 1.0.5** | **Team JRTI** | Lab-scoped AI agentic security assessment and defense planning platform

---

## Overview

Sentinel Defense Lab is a lab-only security assessment and defense-planning platform for sites, programs, and databases. It combines a FastAPI backend, a React operator console, a multi-agent orchestration layer built on the ReAct (Reason-Act-Observe) paradigm, and exportable reporting so teams can review layered defensive posture before changes approach production-adjacent environments. Every assessment run dispatches up to four specialized AI agents that independently reason about a target's security surface through iterative tool calls, producing structured findings mapped to established control frameworks.

What distinguishes Sentinel Defense Lab as an AI agentic tool is its architecture: each agent operates an autonomous ReAct loop, selecting and invoking tools based on LLM-driven reasoning rather than executing a fixed rule sequence. The system abstracts the underlying LLM provider behind a protocol interface, allowing seamless switching between a deterministic mock provider (for development, testing, and demonstrations without an API key) and any OpenAI-compatible chat completions endpoint (OpenAI, Azure OpenAI, Ollama, vLLM). Tool calls, tool results, and intermediate reasoning are captured as a step trace, making the agent's decision path fully inspectable. This agentic design means the assessment adapts to the target metadata it discovers at runtime rather than following a static checklist.

The repository is intentionally constrained to approved lab targets and scenario fixtures. It is built for defensive preparation, remediation planning, control mapping, and auditability. It is not designed for real-world attack automation. Every run step is preserved in an append-only hash-linked audit trail, and guardrails enforce that only explicitly lab-scoped, allowlisted targets can be assessed. The intended audience is security engineers, platform teams, and engineering leads who need a structured, evidence-grounded process for evaluating and hardening defensive controls within a controlled lab boundary.

## Design Philosophy

**Provider abstraction over vendor lock-in.** The agent system defines an `LLMProvider` protocol that any chat completions backend can satisfy. The included `OpenAICompatibleProvider` works with OpenAI, Azure OpenAI, Ollama, vLLM, and any endpoint that implements the OpenAI chat completions contract. A deterministic `MockProvider` ships as the default, enabling development, testing, and demonstrations without an API key. Swapping providers requires only an environment variable change; no code modifications are needed.

**Lab isolation as a first-class constraint.** Every target must be explicitly marked as a lab environment and added to an approved allowlist. Endpoint URLs are pattern-matched against blocked tokens (`prod`, `production`, `live`, `corp`, `aws.com`) and rejected before any agent executes. Attack simulation mode additionally requires a scenario catalog and isolated fixture metadata. These guardrails exist as a safety layer, not a substitute for change governance.

**Append-only audit trail for accountability.** The `AuditLedger` records every lifecycle event -- run start, guardrail pass, agent dispatch, agent completion (with full step traces and token counts), finding submission, defense plan generation, and run completion or failure. This append-only event stream supports post-run review and tamper-evident record keeping.

**Control framework mapping for actionable output.** Findings are not standalone. Each finding is mapped to relevant controls from NIST CSF (2.0-aligned), CIS Controls (v8-aligned), and OWASP ASVS (4.0.3-aligned) based on the affected defense layer. The output is a defense plan that engineering and security teams can execute, not a raw vulnerability dump.

**Mock-first development.** The default configuration requires no external API key and no network access to an LLM endpoint. The `MockProvider` simulates the full multi-step ReAct conversation -- profile reading, surface analysis, finding submission, final summary -- using deterministic logic and role-specific finding templates that evaluate conditions against target metadata. This allows the complete development, testing, and CI pipeline to run without incurring API costs or requiring secrets in the environment.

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
2. The API creates a `Run` in `QUEUED` status. If the run violates a uniqueness constraint, the endpoint returns HTTP 409 instead of creating a duplicate.
3. `RunCoordinator` transitions the run to `RUNNING` and validates guardrails (lab environment flag, allowlist membership, endpoint pattern check, scenario catalog presence for attack simulation mode). A `GuardrailViolation` exception blocks the run if any check fails.
4. Up to four `AgentRunner` instances execute in parallel via a shared bounded `ThreadPoolExecutor` (configured by `SDL_MAX_PARALLEL_AGENTS`), each with its own `LLMProvider` instance, `ToolRegistry` (seeded with the target context), and role-specific system prompt composed by `build_system_prompt()`.
5. Each agent follows a ReAct loop: `read_target_profile` -> `analyze_security_surface` (one or more areas) -> `submit_finding` (one per identified gap) -> final text summary.
6. Findings, evidence items, control mappings, agent step traces (including tool inputs and outputs), and audit events are persisted to the database.
7. A synthesized defense plan is generated with an executive summary, prioritized remediation actions, and per-framework control mappings, then exported on demand in Markdown, JSON, or PDF format.

## Agent System Deep Dive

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

- **`OpenAICompatibleProvider`**: Uses `httpx` to call any OpenAI-compatible `/v1/chat/completions` endpoint. Configured via `SDL_LLM_BASE_URL`, `SDL_LLM_API_KEY`, and `SDL_LLM_MODEL`. Handles tool call serialization (converting `ToolSpec` to OpenAI function-calling format), response parsing (extracting `ToolCall` objects and usage statistics), and error handling for HTTP failures. The `_parse_response` method implements defensive parsing: empty `choices` arrays return a safe fallback `ProviderResponse` instead of raising an exception, malformed `arguments` strings that fail JSON decoding are replaced with an empty dict, and non-dict parsed arguments are coerced to an empty dict.

- **`MockProvider`**: A deterministic provider that simulates multi-step agentic conversations without any external API call. It tracks conversation state by inspecting the message history and progresses through four phases: (1) emit a `read_target_profile` tool call, (2) emit `analyze_security_surface` calls for areas relevant to the agent's role based on key presence in the connection details, (3) emit `submit_finding` calls using role-specific finding templates that evaluate conditions against the target metadata, and (4) return a final text summary. The mock also responds to mode-specific supplements -- producing attack simulation findings when the system prompt includes the attack simulation supplement, and layered defense owner-mapping findings when the layered view supplement is active. Token usage is simulated with deterministic counts per step phase.

### Tool System

The `ToolRegistry` class in `agents/tools.py` manages tool registration, spec generation, and execution. Each tool is defined by a `ToolSpec` (name, description, JSON Schema parameters) and a handler function. The `ToolSpec.to_openai_dict()` method serializes each tool into the OpenAI function-calling format, allowing the same tool definitions to work with both the mock provider and any OpenAI-compatible endpoint. The registry ships with four built-in tools:

| Tool | Parameters | Description |
|---|---|---|
| `read_target_profile` | (none) | Returns the full target profile from the registry context: display name, endpoint, target kind, lab environment flag, allowlist status, connection details, and operator notes. |
| `analyze_security_surface` | `area` (string, enum of 12 security areas) | Extracts configuration data from the target's connection details for the requested area. Returns present keys with values, missing keys, and the area identifier. The 12 areas are: `admin_exposure`, `browser_security`, `scenario_catalog`, `supply_chain`, `container_security`, `secrets_handling`, `encryption_at_rest`, `backup_recovery`, `privilege_management`, `mfa_coverage`, `logging`, `break_glass`. |
| `submit_finding` | `title` (string), `description` (string), `severity` (enum: low/medium/high/critical), `confidence` (string), `layer` (enum: people/endpoint/application/network/database/secrets/monitoring/resilience), `affected_surface` (string), `recommendation` (string), `rationale` (string), `evidence_title` (string), `evidence_content` (string) | Records a structured security finding into the registry context. |
| `query_scenario_catalog` | (none) | Retrieves the scenario catalog from the target's connection details. Used in attack-defense lab mode to enumerate available simulation scenarios. |

### Role Prompts

System prompts are defined in `agents/prompts.py` and are composed at runtime by `build_system_prompt()`. Each agent role has a dedicated base prompt that specifies the agent's identity and area of expertise, the expected tool-calling sequence (`read_target_profile` -> `analyze_security_surface` -> `submit_finding`), the specific security areas to analyze, output expectations (severity, defense layer, recommendation, evidence grounding), and constraints (no speculation beyond tool-returned data, professional tone).

| Role | Constant | Focus Areas |
|---|---|---|
| SiteAgent | `SITE_AGENT_PROMPT` | Web exposure, admin path isolation, browser security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options), WAF configuration and bypass potential, session management and authentication flows, TLS certificate chain validity |
| AppAgent | `APP_AGENT_PROMPT` | SBOM completeness, dependency pinning, container security (root user, image provenance, read-only filesystem), secrets scanning enforcement, egress controls, CI/CD pipeline integrity |
| DbAgent | `DB_AGENT_PROMPT` | Encryption at rest and key ownership, backup and restore validation, privileged role inventory, row-level security, secrets rotation, listener binding |
| PolicyAgent | `POLICY_AGENT_PROMPT` | MFA coverage for privileged access, logging and detection pipeline completeness, break-glass procedure documentation, cross-layer incident response ownership, framework alignment |

Two optional supplements are appended based on the assessment profile:

- **`ATTACK_SIMULATION_SUPPLEMENT`**: Instructs agents to query the scenario catalog, evaluate detection/containment/recovery for each scenario, map scenario steps to responsible owners, and assess telemetry sufficiency for post-exercise reconstruction.
- **`LAYERED_VIEW_SUPPLEMENT`**: Instructs agents to tag findings with primary and secondary defense layers, identify cross-layer dependencies, recommend named owners and review cadences, and highlight layers lacking both preventive and detective controls.

### AgentRunner ReAct Loop

The `AgentRunner` class in `agents/runtime.py` implements the ReAct loop. It maintains a message list initialized with the system prompt and an initial context message describing the assessment target. On each iteration:

1. Call `provider.chat_completion()` with the current message history and available tool specs. If the provider raises an exception, log the error and break out of the loop.
2. Accumulate token usage from `ProviderResponse.usage`.
3. If the response contains no tool calls, record a `final_answer` step and break.
4. If the response contains tool calls, append the assistant message to the history, then for each tool call: check whether the step counter has reached `max_steps` and set an `exhausted` flag to terminate if so (pre-check before tool execution); record a `tool_call` step (with tool name and input); execute the tool via `ToolRegistry.execute()`; record a `tool_result` step (with tool output); append the tool result as a `tool` message.
5. After processing all tool calls in a response, if the `exhausted` flag is set or the step counter has reached `max_steps`, log a warning and break.

The default `max_steps` is 40 (configurable via `SDL_AGENT_MAX_STEPS`). The default temperature is 0.2 (configurable via `SDL_AGENT_TEMPERATURE`).

After the loop, the runner collects findings from the `ToolRegistry` context (populated by `submit_finding` calls) into `AgentFinding` dataclasses and builds a summary string with finding count, severity breakdown, and the final answer content (truncated to 500 characters). The returned `AgentResult` contains: the agent role, the full step trace (`list[AgentStep]`), the list of structured findings (`list[AgentFinding]`), the summary string, the total step count, and the total token count.

## Operating Modes

| Mode | Enum Value | Purpose | Prompt Supplements | Guardrail Requirements |
|---|---|---|---|---|
| DefensePlannerMode | `defense_planner` | Baseline hardening plan across exposure, identity, secrets, logging, and recovery | None | Lab environment flag, allowlist membership, endpoint pattern check |
| LayeredDefenseMode | `layered_defense` | Organize findings by defense layer and owner boundary; identify cross-layer gaps | `LAYERED_VIEW_SUPPLEMENT` | Lab environment flag, allowlist membership, endpoint pattern check |
| AttackDefenseLabMode | `attack_defense_lab` | Scenario-driven lab simulation mapped to detective, preventive, and recovery controls | `ATTACK_SIMULATION_SUPPLEMENT` | Lab environment flag, allowlist membership, endpoint pattern check, scenario catalog presence in target connection details |

## Safety Scope

Sentinel Defense Lab operates exclusively within a lab boundary. Every target must carry an explicit lab-environment flag and be present on an approved allowlist. Endpoint URLs are pattern-matched against blocked tokens (`prod`, `production`, `live`, `corp`, `aws.com`) and rejected before any agent executes.

**This repository is for:**

- Authorized lab simulations against explicitly scoped targets
- Control validation before release or review
- Defensive posture analysis and remediation planning
- Ownership mapping and accountability tracking
- Evidence collection for internal review

**This repository is not for:**

- Live scanning of production systems or third-party infrastructure
- Autonomous remediation or automated patching of real environments
- Real-world attack automation or offensive exploitation
- Bypass of identity, network, or application controls
- Destructive actions against live or production-adjacent environments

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
│   │   ├── api.py               # FastAPI router with all endpoints
│   │   ├── schemas.py           # Pydantic request/response schemas
│   │   ├── database.py          # SQLAlchemy engine and session factory
│   │   ├── agents/
│   │   │   ├── provider.py      # LLMProvider protocol, OpenAICompatibleProvider, MockProvider
│   │   │   ├── tools.py         # ToolRegistry with built-in security assessment tools
│   │   │   ├── prompts.py       # Role-specific system prompts and mode supplements
│   │   │   └── runtime.py       # AgentRunner ReAct loop and result dataclasses
│   │   ├── services/
│   │   │   ├── run_coordinator.py  # Run lifecycle, guardrails, parallel agent dispatch
│   │   │   ├── audit.py            # Append-only hash-linked audit ledger
│   │   │   ├── controls.py         # Control framework mapping logic
│   │   │   └── reports.py          # Defense plan and Markdown/JSON/PDF report generation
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
- Expandable agent trace viewer showing tool calls, tool results, and final answers per agent
- Review of findings, evidence, and control mappings
- Export of defense plans in Markdown, JSON, and PDF
- LLM configuration inspection in the settings view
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
| `GET` | `/api/health` | Health check returning service name, version, release series, author, scope, and max parallel agents |
| `GET` | `/api/version` | Version and release metadata (app name, version, release series, safe scope) |
| `GET` | `/api/settings` | Public application settings including LLM provider, model, agent max steps, report formats, blocked patterns, and CORS origins |
| `GET` | `/api/dashboard` | Dashboard metrics (asset count, profile count, active runs, high-risk findings), recent runs, risk distribution, and guardrail status |

### Catalogs

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/catalog/modes` | Available operating modes with descriptions |
| `GET` | `/api/catalog/frameworks` | Supported control frameworks (NIST CSF, CIS Controls, OWASP ASVS) with version and description |
| `GET` | `/api/catalog/agent-roles` | Agent role catalog (SiteAgent, AppAgent, DbAgent, PolicyAgent) with focus areas |

### Assets, Profiles, and Runs

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/assets` | List registered assets |
| `POST` | `/api/assets` | Register a new lab-scoped asset |
| `GET` | `/api/profiles` | List assessment profiles |
| `GET` | `/api/runs` | List all runs |
| `POST` | `/api/runs` | Create and queue a new run (returns HTTP 202 on success, HTTP 409 on integrity constraint violation) |
| `GET` | `/api/runs/{run_id}` | Retrieve run details with findings, evidence, events, and agent step traces |
| `GET` | `/api/runs/{run_id}/report?format=markdown\|json\|pdf` | Export defense plan report in the requested format |

### Administration

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/demo/reset` | Reset demo data (restricted to development environment and loopback addresses by default) |

More detail: [`docs/api.md`](docs/api.md)

## Quality Gates

### Backend

```bash
cd backend
.venv/bin/ruff check .          # Linting (ruff)
.venv/bin/mypy src              # Static type checking (mypy)
.venv/bin/pytest                # 21 unit and integration tests (pytest)
.venv/bin/pip-audit --progress-spinner off   # Dependency vulnerability audit
```

### Frontend

```bash
cd frontend
npm run lint                    # ESLint
npx tsc --noEmit                # TypeScript type checking
npm run test                    # Unit tests (Vitest)
npm run build                   # Production build (Vite)
npm audit --audit-level=high    # Dependency vulnerability audit
npm run test:e2e                # End-to-end tests (Playwright)
```

## Configuration Reference

All settings use the `SDL_` environment variable prefix and are managed by Pydantic Settings. An `.env` file in the repository root is automatically loaded if present.

| Variable | Description | Default |
|---|---|---|
| `SDL_ENVIRONMENT` | Runtime environment identifier | `development` |
| `SDL_DATABASE_URL` | SQLAlchemy database URL | `sqlite:///data/sentinel-defense-lab.db` |
| `SDL_API_HOST` | API bind address | `127.0.0.1` |
| `SDL_API_PORT` | API bind port | `8400` |
| `SDL_ALLOW_DEMO_RESET` | Enable the `/api/demo/reset` endpoint | `true` |
| `SDL_DEMO_RESET_LOCAL_ONLY` | Restrict demo reset to loopback addresses | `true` |
| `SDL_FRONTEND_ORIGIN` | Comma-separated CORS origins | `http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:4173,http://localhost:4173` |
| `SDL_MAX_PARALLEL_AGENTS` | Maximum agents per run (also bounds the shared ThreadPoolExecutor) | `4` |
| `SDL_MAX_PARALLEL_RUNS` | Maximum concurrent runs | `4` |
| `SDL_DEMO_SEED_ENABLED` | Seed demo assets and targets on startup | `true` |
| `SDL_LLM_PROVIDER` | LLM provider backend (`mock` or `openai`) | `mock` |
| `SDL_LLM_API_KEY` | API key for the OpenAI-compatible provider | (empty) |
| `SDL_LLM_BASE_URL` | Base URL for the OpenAI-compatible endpoint | `https://api.openai.com` |
| `SDL_LLM_MODEL` | Model identifier for the OpenAI-compatible provider | `gpt-4o-mini` |
| `SDL_AGENT_MAX_STEPS` | Maximum ReAct loop steps per agent | `40` |
| `SDL_AGENT_TEMPERATURE` | Sampling temperature for LLM calls | `0.2` |

## Limitations

- The default `mock` provider simulates multi-step agentic conversations using deterministic logic and role-specific finding templates. It does not perform real security analysis. Switch to the `openai` provider with a valid API key to enable model-backed reasoning against target metadata.
- There is no authentication or authorization layer. The API is intended for local and trusted-network use only.
- Guardrail enforcement uses endpoint pattern detection and explicit metadata flags. It is a safety layer intended to prevent accidental production targeting, not a substitute for organizational change governance or network-level isolation.
- The Docker Compose stack is intended for local development and review environments. It is not hardened for internet-facing deployment.
- The backend uses SQLite by default, which is a single-writer, single-node database. It is suitable for development and small team use but does not support concurrent write-heavy workloads.
- Agent tool outputs are truncated to 2000 characters in audit event storage. Full tool output is available during the agent's ReAct loop but may be abbreviated in post-run inspection.
- The `query_scenario_catalog` tool returns scenario data from the target's connection details fixture. Scenarios are operator-defined, not dynamically generated.

## License

MIT
