# Operating Modes

Version: `1.0.5` | Author: Team JRTI | Release series: `1.0`

---

## Overview

Sentinel Defense Lab provides three operating modes, each producing a distinct assessment perspective while sharing the same underlying agent infrastructure, data model, and control-framework alignment. The mode is determined by the `AssessmentProfile` selected when creating a run. Each profile specifies a mode enum value (`defense_planner`, `layered_defense`, or `attack_defense_lab`) along with two boolean flags -- `include_attack_simulation` and `include_layered_view` -- that control supplemental prompt injection and guardrail requirements.

## Mode Summary Table

| Mode | `AssessmentMode` Enum Value | `include_attack_simulation` | `include_layered_view` | Additional Guardrail |
|---|---|---|---|---|
| Defense Planner | `defense_planner` | `false` | `false` | None |
| Layered Defense | `layered_defense` | `false` | `true` | None |
| Attack-Defense Lab | `attack_defense_lab` | `true` | `true` | `scenario_catalog` must be non-empty |

## Shared Invariants

All modes share the following invariants regardless of configuration:

- Targets must be approved lab targets (`is_lab_environment=True`, `allowlisted=True`).
- Endpoint strings are checked against blocked patterns (`prod`, `production`, `live`, `corp`, `aws.com`) before any agent executes.
- Findings are normalized into the same domain schema: `Finding` with `severity`, `confidence`, `layer`, `affected_surface`, `recommendation`, `rationale`, and linked `EvidenceItem` and `ControlMapping` records.
- All runs produce an append-only, hash-linked audit trail via the `AuditLedger`.
- Reports can be exported in Markdown, JSON, or PDF format.
- Control mappings align to one or more of: NIST CSF (2.0-aligned), CIS Controls (v8-aligned), and OWASP ASVS (4.0.3-aligned).
- The same four agent roles are available in all modes: `SiteAgent`, `AppAgent`, `DbAgent`, `PolicyAgent`.
- Release and version metadata is embedded in all API responses, reports, and audit events.

---

## DefensePlannerMode

**Mode identifier:** `defense_planner`

**Profile configuration:**

| Flag | Value |
|---|---|
| `include_attack_simulation` | `false` |
| `include_layered_view` | `false` |

### Purpose

Create a prioritized baseline hardening plan for a lab asset (site, program, or database). This is the default assessment mode, suitable for initial security baselines, pre-release validation, and broad hardening cycles.

### Agent Behavior

Each agent receives only its base system prompt without any supplements. Agents analyze the target's connection details against their focus areas and produce findings grounded in the observed metadata:

- **SiteAgent** evaluates: administrative interface exposure, browser security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options), WAF configuration, session management, authentication flows, and TLS configuration.
- **AppAgent** evaluates: SBOM completeness, dependency pinning, container security posture (root user, image provenance), secrets scanning enforcement, egress controls, and CI/CD pipeline integrity.
- **DbAgent** evaluates: encryption at rest, backup/restore validation evidence, privileged role inventory, row-level security policies, secrets rotation schedules, and database listener exposure.
- **PolicyAgent** evaluates: MFA coverage for privileged paths, logging and detection pipeline completeness, break-glass documentation and testing evidence, incident response ownership, and policy alignment with active frameworks.

### Findings Produced

DefensePlannerMode produces findings that address configuration gaps, missing controls, and hardening opportunities identified from the target's metadata. Each finding maps to a specific defense layer and receives control mappings from all three frameworks (NIST CSF, CIS Controls, OWASP ASVS) based on the finding's layer.

### Findings Not Produced

DefensePlannerMode does not produce:

- Attack scenario simulation findings (no scenario-to-response mappings).
- Layered defense ownership recommendations (no layer owner map findings).
- Cross-layer dependency analysis (no cascade failure findings).

### Typical Output

- Prioritized action list sorted by severity (immediate / next_sprint / roadmap).
- Executive summary with asset name, mode, finding count, and overall risk.
- Highest-risk findings with evidence and control mappings.
- Per-finding remediation recommendations with owner hints derived from defense layers.

### Guardrail Requirements

Standard guardrails apply:

- `is_lab_environment` must be `true`.
- `allowlisted` must be `true`.
- Endpoint must not match blocked patterns.

No additional guardrails beyond the standard set.

---

## LayeredDefenseMode

**Mode identifier:** `layered_defense`

**Profile configuration:**

| Flag | Value |
|---|---|
| `include_attack_simulation` | `false` |
| `include_layered_view` | `true` |

### Purpose

Organize the assessment into explicit defense layers so operators can assign responsibility and accountability across the control stack. This mode is designed for environments where multiple teams own different parts of the defensive architecture, or where an audit or release requires defense-in-depth visibility.

### Agent Behavior

Each agent receives its base system prompt plus the `LAYERED_VIEW_SUPPLEMENT`, which adds the following instructions:

- For each finding, explicitly tag the primary defense layer and any secondary layers affected.
- Identify cross-layer dependencies where a control failure in one layer cascades to another.
- Recommend a named owner and review cadence for every active defense layer referenced.
- Call `analyze_security_surface` with area `"layer_ownership"` to check for existing owner mappings.
- Highlight any layers that lack both a preventive and a detective control.

In practice (with the mock provider), each agent produces all of its standard baseline findings plus an additional finding recommending an explicit layer owner map for its default defense layer.

### Defense Layers

The eight defense layers used for finding classification are:

| Layer | Description | Default Owner Hint |
|---|---|---|
| `people` | Security awareness, operator training, privileged workflows | Security Program |
| `endpoint` | Host and runtime hardening, container security, build hygiene | Endpoint Engineering |
| `application` | Web exposure, admin surfaces, browser security, session management | Application Security |
| `network` | Segmentation, WAF, perimeter controls, communications security | Platform Engineering |
| `database` | Stored data protection, privilege management, row-level security | Database Operations |
| `secrets` | Credential lifecycle, secrets scanning, vault management | Identity and Secrets |
| `monitoring` | Logging, event correlation, detection pipelines, audit review | Security Operations |
| `resilience` | Backup/restore, recovery plans, break-glass procedures | Incident Response |

### Findings Produced

LayeredDefenseMode produces all findings that DefensePlannerMode would produce, plus:

- A per-agent finding recommending an explicit layer owner map for each active agent's primary defense layer. These findings have `severity: low` and `confidence: medium`.
- Findings are explicitly tagged with their primary defense layer.

### Findings Not Produced

LayeredDefenseMode does not produce:

- Attack scenario simulation findings (no scenario-to-response mappings).
- Scenario-driven detection gap findings.

### Typical Output

- Layered action plan with findings grouped by defense layer.
- Owner-oriented control recommendations with named ownership hints per layer.
- Evidence organized by defensive layer.
- Coverage gap analysis highlighting layers without paired preventive and detective controls.
- Explicit layer owner map recommendations from each participating agent.

### Guardrail Requirements

Standard guardrails apply. No additional guardrails beyond the standard set. The `include_attack_simulation` flag is `false`, so no scenario catalog is required.

---

## AttackDefenseLabMode

**Mode identifier:** `attack_defense_lab`

**Profile configuration:**

| Flag | Value |
|---|---|
| `include_attack_simulation` | `true` |
| `include_layered_view` | `true` |

### Purpose

Exercise approved lab scenarios and map each simulated adversary step to defensive controls and recovery actions. This mode validates the full defensive chain: detection, blocking, containment, and recovery. It is the most comprehensive assessment mode and is intended for isolated, approved lab environments with pre-prepared scenario fixtures.

### Agent Behavior

Each agent receives its base system prompt plus both the `ATTACK_SIMULATION_SUPPLEMENT` and the `LAYERED_VIEW_SUPPLEMENT`, which add the following combined instructions:

**From the attack simulation supplement:**

- Call `analyze_security_surface` with area `"attack_scenarios"` to retrieve the active scenario catalog.
- For each scenario, evaluate whether the target's defenses would detect, contain, and recover from the simulated attack path within acceptable time bounds.
- Map each scenario step to the responsible detection rule, escalation owner, and recovery procedure.
- Submit findings for any scenario-to-response gap where the defensive chain is incomplete or untested.
- Assess whether telemetry is sufficient to reconstruct the attack timeline post-exercise.

**From the layered view supplement:**

- Tag each finding with its primary defense layer and any secondary layers affected.
- Identify cross-layer dependencies and cascade failures.
- Recommend named owners and review cadences per layer.
- Highlight layers lacking both preventive and detective controls.

In practice (with the mock provider), the following additional findings are generated beyond the standard baseline:

- **SiteAgent** produces a finding about credential abuse scenarios needing stronger detection hooks (severity: high, layer: monitoring).
- **PolicyAgent** produces a finding about scenario-to-response coverage needing an explicit drill record (severity: medium, layer: monitoring).
- All agents produce a layer owner map recommendation finding (severity: low).

### Findings Produced

AttackDefenseLabMode produces all findings from DefensePlannerMode and LayeredDefenseMode, plus:

- Scenario-specific detection gap findings mapped to the target's scenario catalog.
- Findings assessing whether telemetry is sufficient to reconstruct simulated attack timelines.
- Scenario-to-response coverage findings evaluating the completeness of detection, escalation, and recovery chains.

### Findings Not Produced

All relevant finding types are produced in this mode. If the scenario catalog or connection details do not contain data for a particular check, that check simply does not trigger a finding.

### Typical Output

- Simulated attack path summaries mapped to specific scenarios.
- Detection, blocking, and recovery gap analysis per scenario.
- Recovery-focused actions for scenarios where defensive controls were insufficient.
- Explicit evidence showing which protective signals were present or missing.
- Layered defense ownership recommendations.
- Full control-framework-aligned mappings.

### Guardrail Requirements

AttackDefenseLabMode requires all standard guardrails plus one additional requirement:

| Check | Condition | Violation Message |
|---|---|---|
| Lab environment | `target.is_lab_environment` must be `True` | "Runs are blocked unless the target is explicitly marked as a lab environment." |
| Allowlist | `target.allowlisted` must be `True` | "Runs are blocked unless the target is on the approved lab allowlist." |
| Blocked patterns | Endpoint must not contain blocked substrings | "Runs are blocked because the endpoint resembles a production destination." |
| Scenario catalog | `connection_details.scenario_catalog` must be non-empty | "AttackDefenseLabMode requires a scenario catalog and isolated lab fixture metadata." |

The scenario catalog requirement ensures that attack simulation only proceeds when the lab target has been explicitly prepared with scenario fixtures. This prevents simulation execution against targets that lack the necessary metadata for meaningful adversary path analysis.

---

## Mode Selection Guidance

### Use DefensePlannerMode when:

- Establishing a security baseline for a newly registered lab asset.
- Reviewing a new lab replica before the first assessment cycle.
- Preparing for a broad hardening cycle without scenario-specific requirements.
- Generating a prioritized remediation list for engineering teams.
- Performing a quick posture check with minimal guardrail overhead.

### Use LayeredDefenseMode when:

- Multiple teams own different parts of the control stack and need ownership-oriented findings.
- A release or compliance audit requires defense-in-depth visibility across all layers.
- Findings need to be grouped by ownership domain for delegation.
- Cross-layer dependencies need to be surfaced to identify cascade failure risks.
- Organizational accountability for each defense layer needs to be documented.

### Use AttackDefenseLabMode when:

- The target is fully isolated and explicitly approved for simulation.
- Scenario fixtures are prepared and configured in the target's `connection_details.scenario_catalog`.
- The goal is to validate detection, blocking, containment, and recovery together.
- The assessment needs to produce evidence of defensive chain completeness for each approved scenario.
- Blue-team alignment and post-exercise review documentation is required.

---

## Profile-to-Mode Mapping (Seeded Profiles)

The application seeds three default assessment profiles:

| Profile Name | Mode | `include_attack_simulation` | `include_layered_view` | Guidance Focus |
|---|---|---|---|---|
| Baseline Defense Planner | `defense_planner` | `false` | `false` | configuration, identity, logging, backup |
| Layered Defense Review | `layered_defense` | `false` | `true` | layering, owner mapping, defense in depth |
| Attack-Defense Lab Exercise | `attack_defense_lab` | `true` | `true` | scenario replay, blue-team alignment |

All three profiles enable all three control frameworks (NIST CSF, CIS Controls, OWASP ASVS) and allow up to 4 parallel agents.
