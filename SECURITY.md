# Security Policy

Version: `1.0.5` | Author: Team JRTI | Release series: `1.0`

---

## Supported Versions

| Version | Status |
|---|---|
| 1.0.x | Supported (current) |
| < 1.0 | Unsupported |

Only the latest release in the 1.0.x series receives security fixes. Older releases are not maintained.

---

## Reporting Vulnerabilities

Report vulnerabilities through GitHub Security Advisories or by contacting the Team JRTI maintainers through a private channel. Do not open public issues for suspected security vulnerabilities.

When reporting a vulnerability, include:

- Affected version or commit hash.
- Deployment context (local development, Docker Compose, or custom deployment).
- Detailed reproduction steps.
- Impact assessment (what is exposed, who is affected, and the potential blast radius).
- Suggested mitigations, if known.
- Any relevant log output, screenshots, or request/response captures (with sensitive data redacted).

The maintainers will acknowledge receipt within a reasonable timeframe, assess the severity, and coordinate a fix. Credit will be given to reporters in the release notes unless anonymity is requested.

---

## Security Design Principles

### Intended Scope

Sentinel Defense Lab is designed exclusively for:

- Approved lab and simulation environments.
- Defensive planning and hardening prioritization.
- Remediation action generation and control-framework alignment.
- Evidence capture and auditable reporting.
- Validation of layered defensive controls across isolated targets.

Sentinel Defense Lab is not intended for, and must not be used for:

- Accessing targets without explicit authorization.
- Production attack automation or offensive operations against live systems.
- Disruption of live services, infrastructure, or data.
- Bypass of identity, network, or application controls in non-lab environments.

### Built-In Guardrails

The system enforces the following guardrails before any assessment agent executes:

| Guardrail | Enforcement |
|---|---|
| Lab environment check | Runs are blocked unless the target is explicitly marked as a lab environment (`is_lab_environment=True`). |
| Allowlist check | Runs are blocked unless the target is on the approved lab allowlist (`allowlisted=True`). |
| Production pattern blocking | Runs are blocked when the target endpoint string contains (case-insensitive) any of the blocked substrings: `prod`, `production`, `live`, `corp`, `aws.com`. |
| Scenario catalog requirement | AttackDefenseLabMode runs are blocked unless the target provides a non-empty `scenario_catalog` in its connection details. |
| Audit trail | Every run produces an append-only, hash-linked audit trail. Each event hash is computed as SHA-256 over a deterministic JSON representation including the previous hash, making the chain tamper-evident. |
| Asset environment restriction | Asset creation enforces `environment="lab"` through server-side validation. The `is_lab_environment` flag is always set to `true` on created lab targets regardless of input. |

### No Authentication by Design

The API does not implement authentication or authorization. Sentinel Defense Lab is a lab tool intended to run on trusted local environments or behind organization-controlled network boundaries. Access control must be enforced at the network or proxy layer. This is a deliberate design decision: the platform is not designed for multi-tenant or public-facing deployment.

### CORS Configuration

The backend configures CORS middleware via FastAPI's `CORSMiddleware` with the following defaults:

- **Allowed origins:** `http://127.0.0.1:5173`, `http://localhost:5173`, `http://127.0.0.1:4173`, `http://localhost:4173` (configurable via `SDL_FRONTEND_ORIGIN`).
- **Allowed credentials:** `true`.
- **Allowed methods:** `*` (all methods).
- **Allowed headers:** `*` (all headers).

When deploying behind a reverse proxy, set `SDL_FRONTEND_ORIGIN` to include only the actual public frontend origin. Avoid wildcard origins in any environment that is not fully isolated.

### Threat Model

The project assumes:

- Operators control and trust the local deployment environment.
- Lab targets are isolated from production systems by network segmentation, access controls, or equivalent boundaries.
- Findings, evidence, defense plans, and reports may contain sensitive architectural information about the assessed targets.
- The most likely misuse vector is scope drift: operators extending lab-focused tooling to live-target automation.

The repository therefore prioritizes:

- **Scope restriction** -- Guardrails block execution against non-lab, non-allowlisted, and production-resembling targets.
- **Deterministic auditability** -- Hash-linked, append-only audit events provide a verifiable execution trail for every run.
- **Defense-oriented reporting** -- All outputs are framed as defensive hardening guidance, not offensive playbooks.
- **Explicit documentation of safety boundaries** -- Mode descriptions, API documentation, and guardrail behavior are documented to prevent misinterpretation of the platform's intended scope.

### Data Protection Considerations

- The SQLite database (default) or PostgreSQL database stores all assets, targets, findings, evidence, and reports. Access to the database grants access to all assessment data.
- Exported reports (Markdown, JSON, PDF) may contain sensitive control information, target endpoints, and architectural details.
- The `connection_details` JSON field on lab targets accepts freeform metadata. Operators should avoid storing real production secrets, tokens, or connection strings in this field.
- Agent step data recorded in audit events may include tool inputs and outputs with target-specific information.
- When using the OpenAI provider, target metadata (including connection details) is transmitted to the configured LLM endpoint. Operators should evaluate the data handling and privacy policies of their chosen LLM provider.

---

## Release Posture

Release 1.0.5 maintains the stable API and architecture established in 1.0.0, with the following hardening improvements:

- A shared bounded `ThreadPoolExecutor` for agent execution, replacing per-run thread pool creation and providing a global ceiling on agent concurrency.
- Loop safety in the agent execution loop: an `exhausted` flag and inner-loop `max_steps` checks prevent step budget overruns when the provider returns multiple tool calls in a single response.
- Defensive parsing throughout the agent pipeline: tool call argument deserialization, connection detail extraction, and tool execution all handle malformed or unexpected data without crashing.
- Defensive enum conversion for severity and layer values from agent output, with safe fallbacks to prevent finding persistence failures.

The release continues to provide:

- A stable, versioned API with explicit release metadata across all API responses, reports, and documentation.
- A multi-agent assessment architecture with LLM provider abstraction (mock and OpenAI-compatible).
- Three operating modes (DefensePlannerMode, LayeredDefenseMode, AttackDefenseLabMode) with mode-specific guardrail enforcement.
- Control-framework-aligned reporting (NIST CSF 2.0, CIS Controls v8, OWASP ASVS 4.0.3).
- Tamper-evident audit logging with hash-linked event chains.
- Comprehensive technical documentation for architecture, API, modes, and deployment.

---

## Known Limitations

- The mock provider's assessment logic is fixture-driven and heuristic, producing findings based on connection detail metadata checks rather than live packet capture, intrusive scanning, or real vulnerability exploitation.
- Production-pattern blocking uses conservative string matching (`prod`, `production`, `live`, `corp`, `aws.com`) against endpoint strings. This is a safety backstop, not a substitute for organizational governance and network isolation.
- The OpenAI-compatible provider transmits target metadata (including connection details) to the configured LLM endpoint. Operators should evaluate the data handling and privacy policies of their chosen LLM provider before configuring `SDL_LLM_PROVIDER=openai`.
- Container and local deployments should still be isolated and access-controlled because the database and reports may contain sensitive control information about assessed targets.
- The API does not implement authentication or authorization. Access control must be enforced at the network or proxy layer.

---

## Operational Recommendations

- Keep the repository private or restrict access when storing internal architecture data.
- Rotate demo and local lab credentials regularly.
- Review exported reports before sharing beyond the immediate assessment team.
- Avoid attaching real production secrets, tokens, or connection strings to asset or lab target metadata.
- When using the OpenAI provider, ensure the LLM endpoint meets your organization's data classification and handling requirements.
- Place the API behind a reverse proxy with authentication when exposing beyond localhost.
- Store the SQLite database file and exported reports in an access-controlled location.
- Periodically audit the run event ledger to verify chain integrity.

---

## Contact

For security-related inquiries, contact Team JRTI through the repository's GitHub Security Advisories or through the maintainer channels documented in the repository.
