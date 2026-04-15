# Changelog

All notable changes to Sentinel Defense Lab are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.5] - 2026-04-16

### Fixed

- AgentRunner loop boundary safety: added `exhausted` flag that is set when the step counter reaches `max_steps` during tool call processing, plus a pre-check before each tool execution to prevent executing tools after the step budget is spent
- OpenAICompatibleProvider defensive response parsing in `_parse_response`: empty `choices` arrays now return a safe fallback `ProviderResponse` instead of raising an index error; malformed `arguments` strings that fail `json.loads` are replaced with an empty dict; non-dict parsed arguments are coerced to an empty dict
- `dependency_pinning` check in MockProvider finding templates now flags non-`True` values (previously only triggered on strictly `False`, missing the case where the key was absent or had another falsy value)
- Frontend `plan_json` optional chaining to prevent runtime crash when the defense plan object is missing the `actions` array
- Vitest `act()` warnings in frontend unit tests resolved by wrapping state-updating operations in the appropriate testing utility
- Replaced per-run `ThreadPoolExecutor` creation with a shared bounded `ThreadPoolExecutor` (`_agent_pool`) on the `RunCoordinator`, sized by `SDL_MAX_PARALLEL_AGENTS`, preventing unbounded thread pool allocation under concurrent run load
- SQLAlchemy `IntegrityError` handling in the `POST /api/runs` endpoint: the endpoint now catches `IntegrityError` on `session.flush()`, rolls back the session, and returns HTTP 409 with a descriptive error message instead of propagating an unhandled 500

### Improved

- `pip-audit` egg-info now reflects the correct version (1.0.5) for accurate dependency audit reporting

## [1.0.0] - 2026-04-14

Team JRTI | MIT License

### Added

- AI agent system with ReAct (Reason-Act-Observe) tool-calling loop replacing the previous deterministic rule engine
- `LLMProvider` protocol defining the provider abstraction for chat completion with tool-calling support
- `OpenAICompatibleProvider` implementation supporting OpenAI, Azure OpenAI, Ollama, vLLM, and any endpoint implementing the OpenAI chat completions contract; configured via `SDL_LLM_API_KEY`, `SDL_LLM_BASE_URL`, and `SDL_LLM_MODEL`
- `MockProvider` with deterministic multi-step conversation simulation that follows the same ReAct protocol as a real LLM, progressing through profile reading, security surface analysis, finding submission, and final summary phases
- Role-specific finding templates in the mock provider that evaluate conditions against target connection details (admin exposure, CSP, WAF, SBOM, container security, secrets scanning, encryption at rest, backup recovery, privilege management, MFA coverage, logging, break-glass documentation)
- `ToolRegistry` class with four built-in security assessment tools: `read_target_profile`, `analyze_security_surface`, `submit_finding`, and `query_scenario_catalog`
- `AgentRunner` implementing the ReAct loop with configurable `max_steps` (default 40) and `temperature` (default 0.2), step-level tracing (`tool_call`, `tool_result`, `final_answer`), and per-response token accumulation
- Role-specific system prompts for SiteAgent, AppAgent, DbAgent, and PolicyAgent, each specifying the agent's identity, expected tool-calling sequence, target security areas, and output constraints
- `ATTACK_SIMULATION_SUPPLEMENT` prompt extension for scenario-driven lab exercises requiring scenario catalog queries and detection/containment/recovery evaluation
- `LAYERED_VIEW_SUPPLEMENT` prompt extension for defense-in-depth mode requiring layer tagging, cross-layer dependency identification, and owner mapping
- `build_system_prompt()` function composing base role prompts with optional mode supplements at runtime
- Full agent step trace persistence in audit events, including tool names, tool inputs, tool outputs (truncated to 2000 characters), and final answer content
- Frontend agent trace viewer for inspecting per-agent step history, tool calls, and findings within the run timeline with expandable step details
- LLM configuration exposed in settings UI (provider, model, agent max steps)
- Parallel agent execution via `ThreadPoolExecutor` in `RunCoordinator._run_agents()`, dispatching up to four agents concurrently
- `GuardrailViolation` exception class and guardrail enforcement in `RunCoordinator._enforce_guardrails()`: lab environment flag, allowlist membership, endpoint pattern blocking, and scenario catalog requirement for attack simulation mode
- `SDL_LLM_PROVIDER`, `SDL_LLM_API_KEY`, `SDL_LLM_BASE_URL`, `SDL_LLM_MODEL`, `SDL_AGENT_MAX_STEPS`, and `SDL_AGENT_TEMPERATURE` environment variables in `Settings`
- `SUPPORTED_LLM_PROVIDERS` and `DEFAULT_AGENT_CONFIG` in release metadata
- `DraftFinding` and `DraftEvidence` dataclasses for structured finding collection from agent results before ORM persistence

### Changed

- Replaced deterministic rule engine with agentic tool-calling loop; agents now reason about targets through iterative LLM-driven tool calls rather than static rule evaluation
- `RunCoordinator._run_agents()` now constructs per-agent `LLMProvider`, `ToolRegistry`, and system prompt instances and executes them through `AgentRunner.run()`
- Audit events for `agent_completed` now include full step trace, total steps, and total token count alongside finding count, highest severity, and summary
- Updated release metadata to version `1.0.0`, release series `1.0`, author `Team JRTI`
- README rewritten with comprehensive agent system documentation, architecture diagram, configuration reference, and API reference tables

### Verified

- Backend: ruff linting, mypy static type checking, pytest test suite, pip-audit dependency audit -- all passing
- Frontend: ESLint, Vitest unit tests, Vite production build, npm audit, Playwright end-to-end smoke tests -- all passing

## [0.6.0]

### Added

- Release metadata exposed through backend settings and version endpoints
- Framework catalog and agent-role catalog endpoints
- Richer dashboard and settings views for release, framework, and role metadata
- Dedicated API documentation in `docs/api.md`
- Stronger input validation for lab-scoped asset creation

### Changed

- Standardized repository versioning to `0.6.0`
- Expanded root README to describe scope, architecture, API surface, verification, and release notes
- Expanded report payloads with generator version and supported export-format metadata
- Aligned UI, backend, and documentation around the same release series and safety language

### Verified

- Backend linting, typing, tests, and dependency audit
- Frontend linting, unit tests, production build, dependency audit, and Playwright smoke test
