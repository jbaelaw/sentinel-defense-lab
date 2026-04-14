export type AssetType = 'site' | 'program' | 'database'
export type AssessmentMode = 'defense_planner' | 'layered_defense' | 'attack_defense_lab'
export type RunStatus = 'queued' | 'running' | 'completed' | 'blocked' | 'failed'
export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface LabTarget {
  id: string
  asset_id: string
  target_kind: AssetType
  display_name: string
  endpoint: string
  is_lab_environment: boolean
  allowlisted: boolean
  connection_details: Record<string, unknown>
  notes: string
  created_at: string
}

export interface Asset {
  id: string
  name: string
  asset_type: AssetType
  owner: string
  criticality: string
  environment: string
  summary: string
  created_at: string
  lab_targets: LabTarget[]
}

export interface AssessmentProfile {
  id: string
  name: string
  mode: AssessmentMode
  description: string
  max_parallel_agents: number
  control_frameworks: string[]
  include_attack_simulation: boolean
  include_layered_view: boolean
  guidance: Record<string, unknown>
}

export interface RunSummary {
  id: string
  asset_id: string
  lab_target_id: string
  profile_id: string
  mode: AssessmentMode
  status: RunStatus
  requested_agents: number
  operator_notes: string
  summary: string
  overall_risk: string
  guardrail_status: string
  created_at: string
  started_at: string | null
  completed_at: string | null
}

export interface ControlMapping {
  framework: string
  control_id: string
  title: string
  description: string
  priority: string
}

export interface EvidenceItem {
  id: string
  source_type: string
  title: string
  content: string
  content_type: string
  extra: Record<string, unknown>
  created_at: string
}

export interface Finding {
  id: string
  ordinal: number
  agent_role: string
  title: string
  description: string
  severity: Severity
  confidence: string
  layer: string
  affected_surface: string
  recommendation: string
  rationale: string
  evidence_items: EvidenceItem[]
  control_mappings: ControlMapping[]
}

export interface DefensePlan {
  executive_summary: string
  markdown: string
  plan_json: {
    actions: {
      title: string
      layer: string
      priority: string
      recommendation: string
      owner_hint: string
    }[]
    executive_summary: string
    findings_by_layer: Record<string, number>
    frameworks: string[]
    mode: AssessmentMode
  }
}

export interface RunEvent {
  position: number
  event_type: string
  actor: string
  payload: Record<string, unknown>
  prev_hash: string
  event_hash: string
  created_at: string
}

export interface RunDetail extends RunSummary {
  asset: Asset
  lab_target: LabTarget
  profile: AssessmentProfile
  findings: Finding[]
  defense_plan: DefensePlan | null
  events: RunEvent[]
}

export interface DashboardMetric {
  label: string
  value: number
  trend: string
}

export interface RiskBucket {
  severity: Severity
  count: number
}

export interface DashboardResponse {
  metrics: DashboardMetric[]
  recent_runs: RunSummary[]
  risk_distribution: RiskBucket[]
  guardrails: {
    lab_only: boolean
    blocked_patterns: string[]
    max_parallel_agents: number
  }
}

export interface AgentStep {
  step_number: number
  action: string
  tool_name?: string
  tool_input?: Record<string, unknown>
  tool_output?: string
  content?: string
}

export interface AppSettings {
  app_name: string
  app_version: string
  release_series: string
  safe_scope: string
  max_parallel_agents: number
  max_parallel_runs: number
  demo_reset_enabled: boolean
  frontend_origins: string[]
  blocked_patterns: string[]
  supported_report_formats: string[]
  llm_provider: string
  llm_model: string
  agent_max_steps: number
}

export interface ModeDescriptor {
  id: AssessmentMode
  title: string
  description: string
  safe_scope: string
}

export interface FrameworkDescriptor {
  id: string
  name: string
  short_name: string
  version: string
  description: string
  primary_use: string
}

export interface AgentRoleDescriptor {
  id: string
  title: string
  focus: string
}
