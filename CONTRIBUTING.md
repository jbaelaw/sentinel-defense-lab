# Contributing

Version: `1.0.0` | Author: Team JRTI | Release series: `1.0`

---

## Development Principles

- Keep all changes within the lab-only defensive scope of the repository. Do not introduce features or integrations that enable live-target assessment.
- Preserve or strengthen existing safety guardrails. Any change that relaxes a guardrail check requires explicit justification and maintainer approval.
- Prefer explicit evidence and control mappings over vague summaries. Findings, recommendations, and reports should be grounded in observable data.
- Keep GitHub-facing documentation accurate and specific. Update `README.md`, `docs/`, `SECURITY.md`, and `CONTRIBUTING.md` when behavior, boundaries, or public interfaces change.

---

## Development Environment Setup

### Backend

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

This installs the application in editable mode along with all development dependencies:

| Package | Version | Purpose |
|---|---|---|
| `ruff` | 0.15.10 | Linting and formatting |
| `mypy` | 1.20.1 | Static type checking |
| `pytest` | 9.0.3 | Test runner |
| `pip-audit` | 2.10.0 | Dependency vulnerability auditing |
| `alembic` | 1.18.4 | Database migration management |
| `httpx` | 0.28.1 | HTTP client (also a runtime dependency) |

Python 3.11 or later is required. The project targets Python 3.11 for type checking and linting compatibility.

### Frontend

```bash
cd frontend
npm install
```

Node.js 22 or later is required. Key development dependencies:

| Package | Purpose |
|---|---|
| `typescript` (~6.0.2) | Type checking with strict mode |
| `eslint` (^9.39.4) | Linting with React hooks and refresh plugins |
| `vitest` (^4.1.4) | Unit test runner |
| `@playwright/test` (^1.59.1) | End-to-end test runner |
| `@testing-library/react` (^16.3.2) | React component testing utilities |
| `vite` (^8.0.4) | Build tool and development server |

---

## Quality Gates

Run all quality gates before opening a pull request. Every gate must pass.

### Backend Quality Gates

```bash
cd backend
```

**Linting (ruff):**

```bash
.venv/bin/ruff check .
```

Ruff is configured with `line-length = 100`, `target-version = "py311"`, and the following rule sets: `E` (pycodestyle errors), `F` (pyflakes), `I` (isort), `UP` (pyupgrade), `B` (bugbear), `SIM` (simplify). Rules `B008` and `E501` are ignored.

**Type checking (mypy):**

```bash
.venv/bin/mypy src
```

Mypy is configured with `python_version = "3.11"` and the following strict settings enabled: `warn_unused_configs`, `warn_return_any`, `warn_unreachable`, `strict_equality`, `disallow_untyped_defs`, `check_untyped_defs`. The `reportlab` package is excluded from import checking.

**Tests (pytest):**

```bash
.venv/bin/pytest
```

Tests are located in `backend/tests/`. The test suite covers API endpoints (`test_api.py`), audit ledger integrity (`test_audit.py`), guardrail enforcement (`test_guardrails.py`), and the agent system (`test_agent_system.py`). Pytest runs in quiet mode (`-q`) with `testpaths = ["tests"]`.

**Dependency audit (pip-audit):**

```bash
.venv/bin/pip-audit --progress-spinner off
```

Scans installed packages for known vulnerabilities. Must report no findings at `high` severity or above.

### Frontend Quality Gates

```bash
cd frontend
```

**Linting (eslint):**

```bash
npm run lint
```

ESLint is configured with TypeScript-ESLint, React hooks, and React refresh plugins.

**Unit tests (vitest):**

```bash
npm run test
```

Runs Vitest with jsdom environment and React Testing Library.

**Build (TypeScript + Vite):**

```bash
npm run build
```

Runs `tsc -b` for full TypeScript type checking followed by a Vite production build. The build must complete without errors.

**End-to-end tests (Playwright):**

```bash
npm run test:e2e
```

Runs Playwright browser tests against the built application.

**Dependency audit (npm):**

```bash
npm audit --audit-level=high
```

Scans npm dependencies for known vulnerabilities at `high` severity or above.

### Complete Quality Gate Checklist

| Gate | Command | Location |
|---|---|---|
| Backend lint | `.venv/bin/ruff check .` | `backend/` |
| Backend type check | `.venv/bin/mypy src` | `backend/` |
| Backend tests | `.venv/bin/pytest` | `backend/` |
| Backend dependency audit | `.venv/bin/pip-audit --progress-spinner off` | `backend/` |
| Frontend lint | `npm run lint` | `frontend/` |
| Frontend unit tests | `npm run test` | `frontend/` |
| Frontend build | `npm run build` | `frontend/` |
| Frontend e2e tests | `npm run test:e2e` | `frontend/` |
| Frontend dependency audit | `npm audit --audit-level=high` | `frontend/` |

---

## Pull Request Process

### Before Opening

1. Ensure all quality gates pass locally.
2. Verify that your changes do not relax existing guardrails without explicit justification.
3. Update documentation if your change modifies API endpoints, schemas, guardrail behavior, mode semantics, environment variables, or report output.

### Pull Request Content

Every pull request should include:

- **Motivation** -- Explain why the change is needed. Reference an issue number if applicable.
- **Summary of changes** -- Describe what was changed, added, or removed.
- **Risk assessment** -- Summarize the risk or regression surface. Call out any changes that affect guardrails, the audit ledger, or agent behavior.
- **Verification steps** -- Note which quality gates were run and any additional manual testing performed.
- **Residual limitations** -- Call out any known limitations, follow-up work, or deferred decisions.

### Review Criteria

Reviewers will evaluate:

- Adherence to the lab-only defensive scope.
- Guardrail preservation or strengthening.
- Test coverage for new or modified behavior.
- Type safety and linting compliance.
- Documentation accuracy.
- Schema and API contract stability.

---

## Code Style

### Backend (Python)

- **Formatter/Linter:** ruff (line length 100, Python 3.11 target).
- **Type checking:** mypy with strict settings. All functions must have type annotations (`disallow_untyped_defs`).
- **Import ordering:** Managed by ruff's `I` (isort) rule set.
- **String style:** Double quotes preferred (ruff default).
- **Naming:** Snake case for functions and variables, PascalCase for classes, UPPER_SNAKE_CASE for module-level constants.
- **ORM models:** Suffixed with `ORM` (e.g., `AssetORM`, `RunORM`) to distinguish from Pydantic schemas.
- **Pydantic schemas:** Suffixed with `Create` or `Read` for request/response schemas (e.g., `AssetCreate`, `AssetRead`).

### Frontend (TypeScript/React)

- **Language:** TypeScript with strict mode (~6.0.2).
- **Linter:** ESLint with TypeScript-ESLint, React hooks, and React refresh plugins.
- **Build tool:** Vite 8.
- **Component style:** Functional components with hooks.
- **Type definitions:** Centralized in `src/types.ts`.
- **API client:** Centralized in `src/lib/api.ts`.

---

## Test Requirements

### Backend Tests

- New API endpoints must have corresponding test coverage in `tests/test_api.py`.
- Changes to guardrail logic must have corresponding test coverage in `tests/test_guardrails.py`.
- Changes to the audit ledger must have corresponding test coverage in `tests/test_audit.py`.
- Changes to the agent system (provider, tools, prompts, runtime) must have corresponding test coverage in `tests/test_agent_system.py`.
- Tests use an in-memory SQLite database configured via `conftest.py` fixtures.

### Frontend Tests

- Component changes should include unit tests using Vitest and React Testing Library.
- User-facing workflow changes should include Playwright end-to-end tests.

### Test Principles

- Tests should be deterministic and not depend on external services.
- Use the mock LLM provider for agent system tests.
- Avoid testing implementation details; test observable behavior and contracts.
- Each test should be independent and not rely on state from other tests.

---

## Documentation Standards

- Keep all documentation in Markdown format.
- Update `docs/architecture.md` when the system structure, data model, or agent system changes.
- Update `docs/api.md` when API endpoints, request/response shapes, or error behavior changes.
- Update `docs/modes.md` when operating mode behavior, guardrail requirements, or profile configuration changes.
- Update `docs/deployment.md` when environment variables, prerequisites, or deployment procedures change.
- Update `SECURITY.md` when guardrail behavior, threat model assumptions, or security boundaries change.
- Update `CONTRIBUTING.md` when quality gates, tooling, or contribution processes change.
- Do not leave placeholder or template content in documentation files.
- Keep exported schemas, UI labels, and documentation aligned with the backend API definitions.
- Include version and author metadata at the top of each documentation file.
