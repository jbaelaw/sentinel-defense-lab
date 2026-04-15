# Deployment

Version: `1.0.5` | Author: Team JRTI | Release series: `1.0`

---

## Prerequisites

### Required

| Software | Minimum Version | Purpose |
|---|---|---|
| Python | 3.11+ | Backend runtime |
| Node.js | 22+ | Frontend build and development server |
| npm | (bundled with Node.js) | Frontend dependency management |

### Optional

| Software | Purpose |
|---|---|
| Docker | Containerized deployment via Docker Compose |
| Docker Compose | Multi-service orchestration (PostgreSQL, API, frontend) |

---

## Local Development

### Backend

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/sentinel-defense-lab-api
```

This installs the `sentinel-defense-lab` package in editable mode along with all development dependencies (ruff, mypy, pytest, pip-audit, alembic, httpx). The `sentinel-defense-lab-api` console script starts the Uvicorn server.

Default API address: `http://127.0.0.1:8400`

On first startup, the application:

1. Creates the SQLite database at `data/sentinel-defense-lab.db` (relative to the repository root) if it does not exist.
2. Runs SQLAlchemy `create_all()` to initialize the schema.
3. Seeds demo data (three assets, three lab targets, three assessment profiles) unless `SDL_DEMO_SEED_ENABLED` is `false` or data already exists.

The API also serves interactive documentation:

- Swagger UI: `http://127.0.0.1:8400/docs`
- ReDoc: `http://127.0.0.1:8400/redoc`

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Default UI address: `http://127.0.0.1:5173`

If the frontend is served from a different origin than the API, set the `VITE_API_BASE_URL` environment variable before starting the development server:

```bash
VITE_API_BASE_URL=http://127.0.0.1:8400 npm run dev
```

For a production-like preview build:

```bash
npm run build
npm run preview
```

The preview server runs at `http://127.0.0.1:4173`.

---

## Docker Compose Deployment

The repository includes `infra/docker-compose.yml` for local containerized deployment with PostgreSQL.

### Start the Stack

```bash
cd infra
docker compose up --build
```

### Services

| Service | Image / Build | Exposed Address | Description |
|---|---|---|---|
| `postgres` | `postgres:16-alpine` | `127.0.0.1:5432` | PostgreSQL database for persistent storage |
| `api` | Built from `infra/backend.Dockerfile` | `127.0.0.1:8400` | FastAPI backend service |
| `frontend` | Built from `infra/frontend.Dockerfile` | `127.0.0.1:4173` (mapped from container port 8080) | Static frontend served via preview server |

### Default Docker Compose Configuration

The compose file sets the following environment for the API service:

| Variable | Value |
|---|---|
| `SDL_DATABASE_URL` | `postgresql+psycopg://sdl:sdl@postgres:5432/sentinel_defense_lab` |
| `SDL_API_HOST` | `0.0.0.0` |
| `SDL_API_PORT` | `8400` |
| `SDL_FRONTEND_ORIGIN` | `http://127.0.0.1:4173,http://localhost:4173` |

The PostgreSQL service uses the following defaults:

| Variable | Value |
|---|---|
| `POSTGRES_DB` | `sentinel_defense_lab` |
| `POSTGRES_USER` | `sdl` |
| `POSTGRES_PASSWORD` | `sdl` |

PostgreSQL data is persisted to a named Docker volume (`postgres_data`).

### Stop the Stack

```bash
cd infra
docker compose down
```

To remove volumes and start fresh:

```bash
docker compose down -v
```

---

## Environment Variable Reference

All backend environment variables use the `SDL_` prefix and are loaded via Pydantic Settings from environment variables or a `.env` file at the repository root.

### Core Settings

| Variable | Type | Default | Description |
|---|---|---|---|
| `SDL_DATABASE_URL` | string | `sqlite:///<repo>/data/sentinel-defense-lab.db` | SQLAlchemy database URL. Supports `sqlite:///` for local and `postgresql+psycopg://` for PostgreSQL. |
| `SDL_API_HOST` | string | `127.0.0.1` | Network interface for the API server to bind to. |
| `SDL_API_PORT` | integer | `8400` | Port for the API server. |
| `SDL_ENVIRONMENT` | string | `development` | Runtime environment identifier. Affects demo reset availability. |
| `SDL_FRONTEND_ORIGIN` | string (comma-separated) | `http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:4173,http://localhost:4173` | Allowed CORS origins for the frontend. Multiple origins are separated by commas. Parsed into a list by the `_split_origins` field validator. |

### Concurrency Settings

| Variable | Type | Default | Description |
|---|---|---|---|
| `SDL_MAX_PARALLEL_AGENTS` | integer | `4` | Maximum number of parallel agent workers in the shared agent pool. Also serves as a global ceiling that overrides profile-level settings for `requested_agents`. |
| `SDL_MAX_PARALLEL_RUNS` | integer | `4` | Maximum number of concurrent run executions. Controls the `ThreadPoolExecutor` worker count for the `RunCoordinator` run-level pool. |

### Demo and Seed Settings

| Variable | Type | Default | Description |
|---|---|---|---|
| `SDL_ALLOW_DEMO_RESET` | boolean | `true` | Enables the `POST /api/demo/reset` endpoint. |
| `SDL_DEMO_RESET_LOCAL_ONLY` | boolean | `true` | Restricts `POST /api/demo/reset` to loopback requests (`127.0.0.1`, `::1`, `localhost`). |
| `SDL_DEMO_SEED_ENABLED` | boolean | `true` | Seeds demo data on first startup if no assets exist in the database. |

### LLM Provider Settings

| Variable | Type | Default | Description |
|---|---|---|---|
| `SDL_LLM_PROVIDER` | string | `mock` | Active LLM provider. Supported values: `mock`, `openai`. |
| `SDL_LLM_API_KEY` | string | `""` | API key for the LLM provider. Required when `SDL_LLM_PROVIDER` is `openai`. If empty when provider is `openai`, the system falls back to the mock provider. |
| `SDL_LLM_BASE_URL` | string | `https://api.openai.com` | Base URL for the OpenAI-compatible API endpoint. Allows use of alternative providers (e.g., Azure OpenAI, local inference servers). |
| `SDL_LLM_MODEL` | string | `gpt-4o-mini` | Model identifier passed to the LLM provider. |
| `SDL_AGENT_MAX_STEPS` | integer | `40` | Maximum number of iterations in the agent execution loop per agent. Prevents runaway agent loops. |
| `SDL_AGENT_TEMPERATURE` | float | `0.2` | Sampling temperature for LLM calls. Lower values produce more deterministic output. |

### Frontend Settings

| Variable | Type | Default | Description |
|---|---|---|---|
| `VITE_API_BASE_URL` | string | Same-origin fallback to `http://127.0.0.1:8400` | Frontend API origin override. Set when the UI and API are served from different hosts or ports. This is a Vite build-time variable, not an `SDL_`-prefixed variable. |

---

## LLM Provider Configuration

### Mock Provider (Default)

The default `mock` provider requires no external services or API keys. It simulates a deterministic multi-step agentic conversation that produces findings based on the target's `connection_details` metadata. This is suitable for:

- Local development and testing.
- Demonstrating the platform without incurring LLM costs.
- Deterministic, reproducible assessment results.

No additional configuration is needed. The mock provider is active when `SDL_LLM_PROVIDER` is `mock` (the default) or when `SDL_LLM_PROVIDER` is `openai` but `SDL_LLM_API_KEY` is empty.

### OpenAI Provider

To use a real LLM, configure the OpenAI-compatible provider:

```bash
export SDL_LLM_PROVIDER=openai
export SDL_LLM_API_KEY=sk-your-api-key-here
export SDL_LLM_MODEL=gpt-4o-mini
```

For alternative OpenAI-compatible endpoints (Azure OpenAI, local inference servers, etc.), override the base URL:

```bash
export SDL_LLM_BASE_URL=https://your-endpoint.example.com
```

The provider sends requests to `{SDL_LLM_BASE_URL}/v1/chat/completions` using the standard OpenAI chat completion format with function calling.

---

## Database Options

### SQLite (Default)

SQLite is the default persistence backend for local development. The database file is created at `data/sentinel-defense-lab.db` relative to the repository root. The parent directory is created automatically if it does not exist.

SQLite-specific configuration:

- Foreign keys are enabled via `PRAGMA foreign_keys=ON` on each connection.
- `check_same_thread=False` is set to allow multi-threaded access from the `RunCoordinator`'s thread pools.

SQLite is suitable for single-developer local use and demo environments.

### PostgreSQL (Docker Compose)

PostgreSQL is used when the Docker Compose stack is active. The compose file configures a PostgreSQL 16 (Alpine) container with the following defaults:

- Database: `sentinel_defense_lab`
- User: `sdl`
- Password: `sdl`
- Port: `5432` (bound to `127.0.0.1` only)

The API service connects via `postgresql+psycopg://sdl:sdl@postgres:5432/sentinel_defense_lab`.

To use PostgreSQL outside of Docker Compose, set `SDL_DATABASE_URL` to a valid PostgreSQL connection string with the `psycopg` driver:

```bash
export SDL_DATABASE_URL=postgresql+psycopg://user:password@host:5432/dbname
```

The `psycopg[binary]` package is included in the backend dependencies.

---

## Reverse Proxy Considerations

If you place the stack behind a reverse proxy (e.g., nginx, Caddy, Traefik):

- Keep the API server on a private network or loopback-only bind. Do not expose port 8400 directly to untrusted networks.
- Expose only the frontend externally. Route API requests through the proxy.
- Preserve `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` headers if you add proxy-aware behavior or client IP logging.
- Restrict any admin or operator access path with organization-approved authentication controls.
- Set `VITE_API_BASE_URL` to the public API origin if the UI and API are not served from the same host and port.
- Set `SDL_FRONTEND_ORIGIN` to include the public frontend origin for CORS.
- Consider TLS termination at the proxy layer. The API server does not terminate TLS by default.

---

## Smoke Checks

After starting the stack (either locally or via Docker Compose), verify the services:

```bash
curl http://127.0.0.1:8400/api/health
```

Expected response:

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

```bash
curl -s http://127.0.0.1:5173 | head -1   # local dev
curl -s http://127.0.0.1:4173 | head -1   # docker compose or preview
```

---

## Operational Notes

- The Docker Compose stack is intended for local development and review environments, not for production deployment.
- The platform seeds demo data on first startup unless `SDL_DEMO_SEED_ENABLED` is set to `false`.
- `POST /api/demo/reset` is restricted to development mode and loopback requests by default.
- Store the repository and exported reports in an access-controlled location when using internal architecture data. Reports may contain sensitive control information.
- PostgreSQL data in the Docker Compose stack is bound to `127.0.0.1:5432` only. Do not expose this port externally unless you are on an isolated review host with additional network controls.
- The application uses Uvicorn as the ASGI server with `reload=False` for the packaged console script. For development with auto-reload, run Uvicorn directly:

```bash
cd backend
.venv/bin/uvicorn sentinel_defense_lab.main:app --host 127.0.0.1 --port 8400 --reload
```
