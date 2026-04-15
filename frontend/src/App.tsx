import {
  Activity,
  AppWindow,
  Database,
  FileDown,
  Globe,
  Layers3,
  MoonStar,
  PlayCircle,
  RefreshCw,
  Shield,
  SunMedium,
} from 'lucide-react'
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import './App.css'
import { MetricCard } from './components/MetricCard'
import { SectionCard } from './components/SectionCard'
import { SeverityBadge } from './components/SeverityBadge'
import { StatusBadge } from './components/StatusBadge'
import { api, apiBaseUrl } from './lib/api'
import type {
  AgentRoleDescriptor,
  AgentStep,
  AppSettings,
  Asset,
  AssetType,
  FrameworkDescriptor,
  AssessmentProfile,
  DashboardResponse,
  Finding,
  ModeDescriptor,
  RunDetail,
  RunSummary,
  Severity,
} from './types'

type TabId = 'dashboard' | 'assets' | 'runs' | 'findings' | 'reports' | 'settings'

const tabs: { id: TabId; label: string }[] = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'assets', label: 'Assets' },
  { id: 'runs', label: 'Runs' },
  { id: 'findings', label: 'Findings' },
  { id: 'reports', label: 'Reports' },
  { id: 'settings', label: 'Settings' },
]

const severityWeight: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
}

const reportFormatLabels: Record<string, string> = {
  markdown: 'Markdown',
  json: 'JSON',
  pdf: 'PDF',
}

const assetTypeIcons = {
  site: Globe,
  program: AppWindow,
  database: Database,
}

function toMessage(error: unknown) {
  return error instanceof Error ? error.message : 'Unknown error'
}

function formatDate(value?: string | null) {
  if (!value) {
    return 'Pending'
  }
  return new Date(value).toLocaleString()
}

function prettyMode(mode: string) {
  return mode.replaceAll('_', ' ')
}

function getSeverityWeight(severity: string) {
  return severityWeight[severity as Severity] ?? 0
}

function defaultConnectionDetails(assetType: AssetType) {
  if (assetType === 'site') {
    return {
      tls_enforced: true,
      csp_enabled: false,
      admin_panel_exposed: true,
      waf_enabled: false,
      logging_coverage: 'partial',
      mfa_coverage: 'partial',
      backup_tested: true,
      scenario_catalog: ['credential_abuse', 'admin_surface_review'],
    }
  }
  if (assetType === 'program') {
    return {
      sbom_present: false,
      dependency_pinning: 'partial',
      secrets_scan: false,
      container_root_user: true,
      egress_restricted: false,
      break_glass_documented: false,
      scenario_catalog: ['supply_chain_review', 'token_abuse'],
    }
  }
  return {
    public_bind: false,
    tls_required: true,
    at_rest_encryption: false,
    backup_tested: false,
    privileged_role_count: 4,
    row_level_security: false,
    secrets_rotation_days: 180,
    scenario_catalog: ['privilege_review', 'restore_validation'],
  }
}

function App() {
  const [activeTab, setActiveTab] = useState<TabId>('dashboard')
  const [isDark, setIsDark] = useState(false)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [dashboard, setDashboard] = useState<DashboardResponse | null>(null)
  const [assets, setAssets] = useState<Asset[]>([])
  const [profiles, setProfiles] = useState<AssessmentProfile[]>([])
  const [runs, setRuns] = useState<RunSummary[]>([])
  const [modes, setModes] = useState<ModeDescriptor[]>([])
  const [frameworks, setFrameworks] = useState<FrameworkDescriptor[]>([])
  const [agentRoles, setAgentRoles] = useState<AgentRoleDescriptor[]>([])
  const [settings, setSettings] = useState<AppSettings | null>(null)
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null)
  const [selectedRun, setSelectedRun] = useState<RunDetail | null>(null)
  const [runDetailLoading, setRunDetailLoading] = useState(false)
  const [pollWarning, setPollWarning] = useState<string | null>(null)
  const [expandedAgentTraces, setExpandedAgentTraces] = useState<Set<string>>(new Set())
  const [findingSearch, setFindingSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all')
  const [assetForm, setAssetForm] = useState({
    name: '',
    assetType: 'site' as AssetType,
    owner: '',
    criticality: 'medium',
    summary: '',
    endpoint: '',
    notes: '',
  })
  const [runForm, setRunForm] = useState({
    assetId: '',
    profileId: '',
    requestedAgents: 4,
    operatorNotes: '',
  })
  const selectedRunIdRef = useRef<string | null>(null)

  const loadRun = useCallback(async (runId: string, silent = false) => {
    try {
      if (!silent) {
        setRefreshing(true)
      }
      const detail = await api.getRun(runId)
      if (selectedRunIdRef.current === runId) {
        setSelectedRun(detail)
        setPollWarning(null)
      }
      setRuns((current) => [detail, ...current.filter((run) => run.id !== detail.id)])
    } catch (caughtError) {
      if (silent) {
        if (selectedRunIdRef.current === runId) {
          setPollWarning(toMessage(caughtError))
        }
        return
      }
      if (selectedRunIdRef.current === runId) {
        setSelectedRun(null)
        setPollWarning(null)
      }
      setError(toMessage(caughtError))
    } finally {
      if (selectedRunIdRef.current === runId) {
        setRunDetailLoading(false)
      }
      if (!silent) {
        setRefreshing(false)
      }
    }
  }, [])

  const handleSelectRun = useCallback(
    (runId: string) => {
      selectedRunIdRef.current = runId
      setSelectedRunId(runId)
      setSelectedRun(null)
      setRunDetailLoading(true)
      setPollWarning(null)
      void loadRun(runId)
    },
    [loadRun],
  )

  const refreshAll = useCallback(
    async (initial = false) => {
      try {
        if (initial) {
          setLoading(true)
        } else {
          setRefreshing(true)
        }
        setError(null)
        setPollWarning(null)

        const [
          dashboardData,
          assetData,
          profileData,
          runData,
          settingsData,
          modeData,
          frameworkData,
          agentRoleData,
        ] = await Promise.all([
          api.getDashboard(),
          api.getAssets(),
          api.getProfiles(),
          api.getRuns(),
          api.getSettings(),
          api.getModes(),
          api.getFrameworks(),
          api.getAgentRoles(),
        ])

        setDashboard(dashboardData)
        setAssets(assetData)
        setProfiles(profileData)
        setRuns(runData)
        setSettings(settingsData)
        setModes(modeData)
        setFrameworks(frameworkData)
        setAgentRoles(agentRoleData)

        setRunForm((current) => ({
          assetId: current.assetId || assetData[0]?.id || '',
          profileId: current.profileId || profileData[0]?.id || '',
          requestedAgents: current.requestedAgents,
          operatorNotes: current.operatorNotes,
        }))

        const previousRunId = selectedRunIdRef.current
        const nextRunId = previousRunId ?? runData[0]?.id ?? null
        if (nextRunId) {
          selectedRunIdRef.current = nextRunId
          setSelectedRunId(nextRunId)
          if (previousRunId !== nextRunId) {
            setSelectedRun(null)
          }
          setRunDetailLoading(true)
          await loadRun(nextRunId, true)
        } else {
          selectedRunIdRef.current = null
          setSelectedRun(null)
          setRunDetailLoading(false)
          setPollWarning(null)
        }
      } catch (caughtError) {
        setError(toMessage(caughtError))
      } finally {
        setLoading(false)
        setRefreshing(false)
      }
    },
    [loadRun],
  )

  useEffect(() => {
    const storedTheme = window.localStorage.getItem('sdl-theme')
    const nextDark = storedTheme
      ? storedTheme === 'dark'
      : window.matchMedia('(prefers-color-scheme: dark)').matches
    setIsDark(nextDark)
    document.documentElement.dataset.theme = nextDark ? 'dark' : 'light'
  }, [])

  useEffect(() => {
    void refreshAll(true)
  }, [refreshAll])

  useEffect(() => {
    selectedRunIdRef.current = selectedRunId
  }, [selectedRunId])

  useEffect(() => {
    if (!selectedRunId) {
      return
    }

    const isActive = selectedRun?.id === selectedRunId && (selectedRun.status === 'queued' || selectedRun.status === 'running')
    if (!isActive) {
      return
    }

    const timer = window.setInterval(() => {
      void loadRun(selectedRunId, true)
    }, 1500)

    return () => window.clearInterval(timer)
  }, [loadRun, selectedRunId, selectedRun?.id, selectedRun?.status])

  const currentRun = selectedRun?.id === selectedRunId ? selectedRun : null
  const selectedProfile = profiles.find((profile) => profile.id === runForm.profileId) ?? profiles[0]
  const effectiveAgentCeiling = Math.min(
    selectedProfile?.max_parallel_agents ?? settings?.max_parallel_agents ?? 4,
    settings?.max_parallel_agents ?? 4,
  )
  const reportFormats = currentRun?.defense_plan ? settings?.supported_report_formats ?? [] : []
  const currentRunRoles = useMemo(() => {
    if (!currentRun) {
      return []
    }

    const dispatchedRoles = currentRun.events
      .filter((event) => event.event_type === 'agent_dispatched')
      .map((event) => String(event.payload.role ?? event.actor))
    const findingRoles = currentRun.findings.map((finding) => finding.agent_role)
    return [...new Set([...dispatchedRoles, ...findingRoles])]
  }, [currentRun])

  const filteredFindings = useMemo(() => {
    const findings = currentRun?.findings ?? []
    return findings
      .filter((finding) => severityFilter === 'all' || finding.severity === severityFilter)
      .filter((finding) => {
        const haystack = `${finding.title} ${finding.description} ${finding.recommendation}`.toLowerCase()
        return haystack.includes(findingSearch.toLowerCase())
      })
      .sort((left, right) => getSeverityWeight(right.severity) - getSeverityWeight(left.severity) || left.ordinal - right.ordinal)
  }, [currentRun?.findings, findingSearch, severityFilter])

  const selectedAsset = assets.find((asset) => asset.id === runForm.assetId) ?? assets[0]
  const canCreateRun =
    assets.length > 0 &&
    profiles.length > 0 &&
    Boolean(runForm.assetId) &&
    Boolean(runForm.profileId)

  useEffect(() => {
    setRunForm((current) =>
      current.requestedAgents > effectiveAgentCeiling
        ? { ...current, requestedAgents: effectiveAgentCeiling }
        : current,
    )
  }, [effectiveAgentCeiling])

  async function handleCreateAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    try {
      setRefreshing(true)
      const createdAsset = await api.createAsset({
        name: assetForm.name,
        asset_type: assetForm.assetType,
        owner: assetForm.owner,
        criticality: assetForm.criticality,
        environment: 'lab',
        summary: assetForm.summary,
        lab_target: {
          display_name: `${assetForm.name.toLowerCase().replaceAll(/[^a-z0-9]+/g, '-')}-target`,
          endpoint: assetForm.endpoint,
          allowlisted: true,
          connection_details: defaultConnectionDetails(assetForm.assetType),
          notes: assetForm.notes,
        },
      })
      setAssetForm({
        name: '',
        assetType: 'site',
        owner: '',
        criticality: 'medium',
        summary: '',
        endpoint: '',
        notes: '',
      })
      await refreshAll()
      setRunForm((current) => ({ ...current, assetId: createdAsset.id }))
      setActiveTab('assets')
    } catch (caughtError) {
      setError(toMessage(caughtError))
    } finally {
      setRefreshing(false)
    }
  }

  async function handleCreateRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!canCreateRun) {
      setError('Create at least one asset and choose a profile before starting a run.')
      return
    }
    try {
      setRefreshing(true)
      const createdRun = await api.createRun({
        asset_id: runForm.assetId,
        profile_id: runForm.profileId,
        requested_agents: runForm.requestedAgents,
        operator_notes: runForm.operatorNotes,
      })
      selectedRunIdRef.current = createdRun.id
      setSelectedRunId(createdRun.id)
      setSelectedRun(null)
      setRunDetailLoading(true)
      setPollWarning(null)
      setActiveTab('runs')
      setRunForm((current) => ({ ...current, operatorNotes: '' }))
      await refreshAll()
    } catch (caughtError) {
      setError(toMessage(caughtError))
    } finally {
      setRefreshing(false)
    }
  }

  async function handleResetDemo() {
    try {
      setRefreshing(true)
      await api.resetDemo()
      selectedRunIdRef.current = null
      setSelectedRunId(null)
      setSelectedRun(null)
      setRunDetailLoading(false)
      setPollWarning(null)
      await refreshAll()
    } catch (caughtError) {
      setError(toMessage(caughtError))
    } finally {
      setRefreshing(false)
    }
  }

  function toggleTheme() {
    const nextDark = !isDark
    setIsDark(nextDark)
    document.documentElement.dataset.theme = nextDark ? 'dark' : 'light'
    window.localStorage.setItem('sdl-theme', nextDark ? 'dark' : 'light')
  }

  if (loading) {
    return (
      <main className="app-shell">
        <div className="empty-state">
          <h1>Loading Sentinel Defense Lab</h1>
          <p>Preparing assets, profiles, guardrails, and recent run history.</p>
        </div>
      </main>
    )
  }

  return (
    <main className="app-shell">
      <header className="hero-header">
        <div>
          <p className="eyebrow">Lab-only security simulation and defense planning</p>
          <h1>Sentinel Defense Lab</h1>
          <p className="hero-copy">
            Multi-agent security planning for sites, programs, and databases with layered defense
            views, audit-linked event timelines, and exportable defense plans.
          </p>
          <div className="hero-badges">
            <span className="pill">Release {settings?.app_version ?? '1.0.5'}</span>
            <span className="pill">Series {settings?.release_series ?? '1.0'}</span>
            <span className="pill">{settings?.safe_scope ?? 'Lab-only'}</span>
            <span className="pill">by Team JRTI</span>
          </div>
        </div>
        <div className="hero-actions">
          <button type="button" className="secondary-button" onClick={() => void refreshAll()}>
            <RefreshCw size={16} />
            {refreshing ? 'Refreshing...' : 'Refresh'}
          </button>
          <button
            type="button"
            className="secondary-button"
            onClick={handleResetDemo}
            disabled={settings?.demo_reset_enabled === false}
          >
            <Shield size={16} />
            Reset demo
          </button>
          <button type="button" className="secondary-button" onClick={toggleTheme} aria-pressed={isDark}>
            {isDark ? <SunMedium size={16} /> : <MoonStar size={16} />}
            {isDark ? 'Light mode' : 'Dark mode'}
          </button>
        </div>
      </header>

      {error ? (
        <div className="status-banner status-banner--error" role="alert">
          {error}
        </div>
      ) : null}

      <nav className="tab-strip" aria-label="Primary sections" role="tablist">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            id={`tab-${tab.id}`}
            role="tab"
            className={tab.id === activeTab ? 'tab-button tab-button--active' : 'tab-button'}
            aria-selected={tab.id === activeTab}
            aria-controls={`panel-${tab.id}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      {activeTab === 'dashboard' ? (
        <section id="panel-dashboard" role="tabpanel" aria-labelledby="tab-dashboard">
          <section className="metrics-grid">
            {dashboard?.metrics.map((metric) => (
              <MetricCard key={metric.label} label={metric.label} value={metric.value} trend={metric.trend} />
            ))}
          </section>

          <section className="feature-grid">
            <SectionCard
              title="Operating modes"
              description="Every mode stays within an isolated, approved lab boundary."
            >
              <div className="mode-grid">
                {modes.map((mode) => (
                  <article key={mode.id} className="mode-card">
                    <h3>{mode.title}</h3>
                    <p>{mode.description}</p>
                    <span className="pill">{mode.safe_scope}</span>
                  </article>
                ))}
              </div>
            </SectionCard>

            <SectionCard
              title="Risk distribution"
              description="Current finding counts by severity across stored runs."
            >
              <div className="risk-bars">
                {dashboard?.risk_distribution.map((bucket) => (
                  <div key={bucket.severity} className="risk-row">
                    <SeverityBadge severity={bucket.severity} />
                    <div className="risk-row__bar">
                      <div
                        className={`risk-row__fill risk-row__fill--${bucket.severity}`}
                        style={{ width: `${Math.max(bucket.count * 15, 10)}px` }}
                      />
                    </div>
                    <strong>{bucket.count}</strong>
                  </div>
                ))}
              </div>
            </SectionCard>
          </section>

          <SectionCard
            title="Control frameworks"
            description="Framework mappings used to translate findings into remediation language."
          >
            <div className="catalog-grid">
              {frameworks.map((framework) => (
                <article key={framework.id} className="catalog-card">
                  <div className="catalog-card__header">
                    <strong>{framework.short_name}</strong>
                    <span className="pill">{framework.version}</span>
                  </div>
                  <p>{framework.name}</p>
                  <p>{framework.description}</p>
                  <small>{framework.primary_use}</small>
                </article>
              ))}
            </div>
          </SectionCard>

          <SectionCard
            title="Recent runs"
            description="The latest assessments with risk and guardrail status."
          >
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Mode</th>
                    <th>Status</th>
                    <th>Guardrails</th>
                    <th>Agents</th>
                    <th>Risk</th>
                    <th>Created</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {dashboard?.recent_runs.map((run) => (
                    <tr key={run.id}>
                      <td>{prettyMode(run.mode)}</td>
                      <td>
                        <StatusBadge value={run.status} />
                      </td>
                      <td>
                        <StatusBadge value={run.guardrail_status} kind="guardrail" />
                      </td>
                      <td>{run.requested_agents}</td>
                      <td>
                        <SeverityBadge severity={run.overall_risk} />
                      </td>
                      <td>{formatDate(run.created_at)}</td>
                      <td>{run.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </section>
      ) : null}

      {activeTab === 'assets' ? (
        <section id="panel-assets" className="feature-grid" role="tabpanel" aria-labelledby="tab-assets">
          <SectionCard
            title="Asset inventory"
            description="Approved lab assets for site, program, and database assessment runs."
          >
            <div className="asset-grid">
              {assets.map((asset) => {
                const Icon = assetTypeIcons[asset.asset_type]
                return (
                  <article key={asset.id} className="asset-card">
                    <div className="asset-card__header">
                      <div className="asset-card__icon">
                        <Icon size={18} />
                      </div>
                      <div>
                        <h3>{asset.name}</h3>
                        <p>{asset.summary}</p>
                      </div>
                    </div>
                    <dl>
                      <div>
                        <dt>Type</dt>
                        <dd>{asset.asset_type}</dd>
                      </div>
                      <div>
                        <dt>Owner</dt>
                        <dd>{asset.owner}</dd>
                      </div>
                      <div>
                        <dt>Target</dt>
                        <dd>{asset.lab_targets[0]?.endpoint ?? 'No target'}</dd>
                      </div>
                    </dl>
                  </article>
                )
              })}
            </div>
          </SectionCard>

          <SectionCard
            title="Register asset"
            description="Create a new lab asset and attach a synthetic target profile."
          >
            <form className="form-grid" onSubmit={handleCreateAsset}>
              <label>
                Asset name
                <input
                  required
                  value={assetForm.name}
                  onChange={(event) => setAssetForm((current) => ({ ...current, name: event.target.value }))}
                />
              </label>
              <label>
                Type
                <select
                  value={assetForm.assetType}
                  onChange={(event) =>
                    setAssetForm((current) => ({
                      ...current,
                      assetType: event.target.value as AssetType,
                    }))
                  }
                >
                  <option value="site">Site</option>
                  <option value="program">Program</option>
                  <option value="database">Database</option>
                </select>
              </label>
              <label>
                Owner
                <input
                  required
                  value={assetForm.owner}
                  onChange={(event) => setAssetForm((current) => ({ ...current, owner: event.target.value }))}
                />
              </label>
              <label>
                Criticality
                <select
                  value={assetForm.criticality}
                  onChange={(event) =>
                    setAssetForm((current) => ({ ...current, criticality: event.target.value }))
                  }
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </label>
              <label className="form-grid__wide">
                Summary
                <textarea
                  required
                  rows={3}
                  value={assetForm.summary}
                  onChange={(event) => setAssetForm((current) => ({ ...current, summary: event.target.value }))}
                />
              </label>
              <label className="form-grid__wide">
                Lab target endpoint
                <input
                  required
                  placeholder="https://app-lab.internal"
                  value={assetForm.endpoint}
                  onChange={(event) => setAssetForm((current) => ({ ...current, endpoint: event.target.value }))}
                />
              </label>
              <label className="form-grid__wide">
                Notes
                <textarea
                  rows={3}
                  value={assetForm.notes}
                  onChange={(event) => setAssetForm((current) => ({ ...current, notes: event.target.value }))}
                />
              </label>
              <div className="form-actions form-grid__wide">
                <button type="submit">
                  <Shield size={16} />
                  Create lab asset
                </button>
              </div>
            </form>
          </SectionCard>
        </section>
      ) : null}

      {activeTab === 'runs' ? (
        <section id="panel-runs" className="feature-grid" role="tabpanel" aria-labelledby="tab-runs">
          <SectionCard
            title="Run builder"
            description="Launch a lab-only multi-agent assessment against an approved asset target."
          >
            <form className="form-grid" onSubmit={handleCreateRun}>
              <label>
                Asset
                <select
                  value={runForm.assetId}
                  onChange={(event) => setRunForm((current) => ({ ...current, assetId: event.target.value }))}
                >
                  {assets.map((asset) => (
                    <option key={asset.id} value={asset.id}>
                      {asset.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Profile
                <select
                  value={runForm.profileId}
                  onChange={(event) => setRunForm((current) => ({ ...current, profileId: event.target.value }))}
                >
                  {profiles.map((profile) => (
                    <option key={profile.id} value={profile.id}>
                      {profile.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Parallel agents
                <input
                  type="number"
                  min={1}
                  max={effectiveAgentCeiling}
                  value={runForm.requestedAgents}
                  onChange={(event) =>
                    setRunForm((current) => ({
                      ...current,
                      requestedAgents: Math.min(
                        Math.max(Number(event.target.value), 1),
                        effectiveAgentCeiling,
                      ),
                    }))
                  }
                />
              </label>
              <label className="form-grid__wide">
                Operator notes
                <textarea
                  rows={3}
                  value={runForm.operatorNotes}
                  onChange={(event) =>
                    setRunForm((current) => ({ ...current, operatorNotes: event.target.value }))
                  }
                />
              </label>
              <div className="run-builder-hint form-grid__wide">
                <p>
                  Target: <strong>{selectedAsset?.lab_targets[0]?.display_name ?? 'n/a'}</strong>
                </p>
                <p>
                  Safe scope: <strong>{settings?.safe_scope ?? 'lab_only'}</strong>
                </p>
                <p>
                  Profile ceiling: <strong>{selectedProfile?.max_parallel_agents ?? effectiveAgentCeiling}</strong>
                </p>
                <p>
                  Effective agent ceiling: <strong>{effectiveAgentCeiling}</strong>
                </p>
              </div>
              {assets.length === 0 ? (
                <div className="empty-state small form-grid__wide">
                  <p>Create a lab asset before starting a run.</p>
                </div>
              ) : null}
              <div className="form-actions form-grid__wide">
                <button type="submit" disabled={!canCreateRun}>
                  <PlayCircle size={16} />
                  Start run
                </button>
              </div>
            </form>
          </SectionCard>

          <SectionCard
            title="Run timeline"
            description="Track queued, running, blocked, failed, and completed assessments."
          >
            <div className="run-list">
              {runs.map((run) => (
                <button
                  key={run.id}
                  type="button"
                  className={selectedRunId === run.id ? 'run-item run-item--active' : 'run-item'}
                  onClick={() => handleSelectRun(run.id)}
                >
                  <div>
                    <strong>{prettyMode(run.mode)}</strong>
                    <p>{run.summary}</p>
                  </div>
                  <div className="run-item__meta">
                    <span className="pill">{run.requested_agents} agents</span>
                    <SeverityBadge severity={run.overall_risk} />
                    <StatusBadge value={run.guardrail_status} kind="guardrail" />
                    <StatusBadge value={run.status} />
                  </div>
                </button>
              ))}
            </div>

            {runDetailLoading ? (
              <div className="empty-state small">
                <p>Loading the selected run timeline.</p>
              </div>
            ) : currentRun ? (
              <>
                <div className="run-insight-grid">
                  <article className="run-insight-card">
                    <p className="eyebrow">Execution</p>
                    <strong>{currentRun.requested_agents} parallel roles requested</strong>
                    <div className="pill-row">
                      <StatusBadge value={currentRun.status} />
                      <StatusBadge value={currentRun.guardrail_status} kind="guardrail" />
                      <SeverityBadge severity={currentRun.overall_risk} />
                    </div>
                  </article>
                  <article className="run-insight-card">
                    <p className="eyebrow">Roles In This Run</p>
                    <strong>{currentRunRoles.join(', ') || 'Loading role dispatch'}</strong>
                    <p>{currentRun.profile.name}</p>
                  </article>
                </div>
                {pollWarning ? (
                  <div className="status-banner status-banner--warning" role="status">
                    Live polling missed an update: {pollWarning}
                  </div>
                ) : null}
                <div className="timeline">
                  {currentRun.events.map((event) => {
                    const isAgentCompleted = event.event_type === 'agent_completed'
                    const agentSteps = isAgentCompleted
                      ? ((event.payload.steps ?? []) as AgentStep[])
                      : []
                    const traceKey = event.event_hash
                    const isExpanded = expandedAgentTraces.has(traceKey)
                    return (
                      <article key={event.event_hash} className="timeline-item">
                        <div className="timeline-item__head">
                          <strong>{event.event_type}</strong>
                          <span>{formatDate(event.created_at)}</span>
                        </div>
                        <p>{event.actor}</p>
                        {isAgentCompleted ? (
                          <div className="agent-trace-summary">
                            <span>{event.payload.finding_count as number} finding(s)</span>
                            <span className="pill">{event.payload.total_steps as number} steps</span>
                            <span className="pill">{event.payload.total_tokens as number} tokens</span>
                            {agentSteps.length > 0 ? (
                              <button
                                type="button"
                                className="trace-toggle"
                                onClick={() => {
                                  setExpandedAgentTraces((prev) => {
                                    const next = new Set(prev)
                                    if (next.has(traceKey)) {
                                      next.delete(traceKey)
                                    } else {
                                      next.add(traceKey)
                                    }
                                    return next
                                  })
                                }}
                              >
                                {isExpanded ? 'Hide agent trace' : 'Show agent trace'}
                              </button>
                            ) : null}
                          </div>
                        ) : null}
                        {isExpanded && agentSteps.length > 0 ? (
                          <div className="agent-trace">
                            {agentSteps.map((step) => (
                              <div
                                key={`${traceKey}-${step.step_number}`}
                                className={`agent-step agent-step--${step.action}`}
                              >
                                <div className="agent-step__head">
                                  <span className="agent-step__number">{step.step_number}</span>
                                  <span className="agent-step__action">{step.action}</span>
                                  {step.tool_name ? (
                                    <code className="agent-step__tool">{step.tool_name}</code>
                                  ) : null}
                                </div>
                                {step.tool_input ? (
                                  <pre className="agent-step__io">
                                    {JSON.stringify(step.tool_input, null, 2)}
                                  </pre>
                                ) : null}
                                {step.tool_output ? (
                                  <pre className="agent-step__io">{step.tool_output}</pre>
                                ) : null}
                                {step.content ? (
                                  <p className="agent-step__content">{step.content}</p>
                                ) : null}
                              </div>
                            ))}
                          </div>
                        ) : null}
                        <code>{event.event_hash.slice(0, 18)}</code>
                      </article>
                    )
                  })}
                </div>
              </>
            ) : (
              <div className="empty-state small">
                <p>Select a run to inspect the audit-linked event timeline.</p>
              </div>
            )}
          </SectionCard>
        </section>
      ) : null}

      {activeTab === 'findings' ? (
        <section id="panel-findings" role="tabpanel" aria-labelledby="tab-findings">
          <SectionCard
            title="Findings review"
            description="Filter and sort findings for the selected run."
          >
          {runDetailLoading ? (
            <div className="empty-state small">
              <p>Loading the selected run findings.</p>
            </div>
          ) : currentRun ? (
            <>
              <div className="toolbar">
                <label>
                  Search
                  <input value={findingSearch} onChange={(event) => setFindingSearch(event.target.value)} />
                </label>
                <label>
                  Severity
                  <select
                    value={severityFilter}
                    onChange={(event) => setSeverityFilter(event.target.value as 'all' | Severity)}
                  >
                    <option value="all">All</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </label>
              </div>

              <div className="finding-grid">
                {filteredFindings.map((finding: Finding) => (
                  <article key={finding.id} className="finding-card">
                    <div className="finding-card__header">
                      <div>
                        <p className="eyebrow">
                          {finding.agent_role} · {finding.layer}
                        </p>
                        <h3>{finding.title}</h3>
                      </div>
                      <SeverityBadge severity={finding.severity} />
                    </div>
                    <p>{finding.description}</p>
                    <p className="finding-card__recommendation">{finding.recommendation}</p>
                    <div className="pill-row">
                      {finding.control_mappings.slice(0, 3).map((control) => (
                        <span key={`${control.framework}-${control.control_id}`} className="pill">
                          {control.framework} {control.control_id}
                        </span>
                      ))}
                    </div>
                    {finding.evidence_items[0] ? (
                      <pre>{finding.evidence_items[0].content}</pre>
                    ) : null}
                  </article>
                ))}
              </div>
            </>
          ) : (
            <div className="empty-state small">
              <p>No run selected. Create a run or choose one from the Runs tab.</p>
            </div>
          )}
          </SectionCard>
        </section>
      ) : null}

      {activeTab === 'reports' ? (
        <section id="panel-reports" role="tabpanel" aria-labelledby="tab-reports">
          <SectionCard
            title="Defense plan"
            description="Review prioritized actions and export the current run report."
            actions={
            currentRun?.defense_plan ? (
              <div className="button-row">
                {reportFormats.map((format) => (
                  <a
                    key={`${currentRun.id}-${format}`}
                    className="secondary-button link-button"
                    href={api.reportUrl(currentRun.id, format)}
                    target="_blank"
                    rel="noreferrer"
                  >
                    <FileDown size={16} />
                    {reportFormatLabels[format] ?? format.toUpperCase()}
                  </a>
                ))}
              </div>
            ) : null
          }
          >
          {runDetailLoading ? (
            <div className="empty-state small">
              <p>Loading the selected defense plan.</p>
            </div>
          ) : currentRun?.defense_plan ? (
            <div className="report-layout">
              <article className="report-summary">
                <h3>Executive summary</h3>
                <p>{currentRun.defense_plan.executive_summary}</p>
                <div className="plan-action-list">
                  {(currentRun.defense_plan.plan_json?.actions ?? []).map((action, index) => (
                    <article key={`${action.layer}-${action.title}-${index}`} className="plan-action">
                      <div className="plan-action__head">
                        <strong>{action.title}</strong>
                        <span className="pill">{action.priority}</span>
                      </div>
                      <p>{action.recommendation}</p>
                      <small>
                        {action.layer} · {action.owner_hint}
                      </small>
                    </article>
                  ))}
                </div>
              </article>
              <article className="report-markdown">
                <h3>Markdown preview</h3>
                <pre>{currentRun.defense_plan.markdown}</pre>
              </article>
            </div>
          ) : (
            <div className="empty-state small">
              <p>Select a completed run to inspect or export its defense plan.</p>
            </div>
          )}
          </SectionCard>
        </section>
      ) : null}

      {activeTab === 'settings' ? (
        <section id="panel-settings" className="feature-grid" role="tabpanel" aria-labelledby="tab-settings">
          <SectionCard title="Platform settings" description="Operational defaults exposed by the backend API.">
            <dl className="settings-list">
              <div>
                <dt>API base</dt>
                <dd>{apiBaseUrl}</dd>
              </div>
              <div>
                <dt>Application version</dt>
                <dd>{settings?.app_version ?? '1.0.5'}</dd>
              </div>
              <div>
                <dt>Release series</dt>
                <dd>{settings?.release_series ?? '1.0'}</dd>
              </div>
              <div>
                <dt>Max parallel agents</dt>
                <dd>{settings?.max_parallel_agents ?? 4}</dd>
              </div>
              <div>
                <dt>Max concurrent runs</dt>
                <dd>{settings?.max_parallel_runs ?? 4}</dd>
              </div>
              <div>
                <dt>Safe scope</dt>
                <dd>{settings?.safe_scope ?? 'lab_only'}</dd>
              </div>
              <div>
                <dt>LLM provider</dt>
                <dd>{settings?.llm_provider ?? 'mock'}</dd>
              </div>
              <div>
                <dt>LLM model</dt>
                <dd>{settings?.llm_model ?? 'gpt-4o-mini'}</dd>
              </div>
              <div>
                <dt>Agent max steps</dt>
                <dd>{settings?.agent_max_steps ?? 40}</dd>
              </div>
              <div>
                <dt>Execution model</dt>
                <dd>
                  {settings?.llm_provider === 'openai'
                    ? 'Model-backed AI agent with ReAct tool-use loop'
                    : 'Mock provider with agentic tool-calling simulation'}
                </dd>
              </div>
              <div>
                <dt>Demo reset</dt>
                <dd>{settings?.demo_reset_enabled ? 'Enabled for local development' : 'Disabled'}</dd>
              </div>
              <div>
                <dt>Allowed origins</dt>
                <dd>{settings?.frontend_origins.join(', ')}</dd>
              </div>
              <div>
                <dt>Blocked endpoint patterns</dt>
                <dd>{settings?.blocked_patterns.join(', ')}</dd>
              </div>
              <div>
                <dt>Report formats</dt>
                <dd>{settings?.supported_report_formats.join(', ')}</dd>
              </div>
            </dl>
          </SectionCard>

          <SectionCard title="Guardrail reminders" description="Hard boundaries that protect against misuse.">
            <ul className="simple-list">
              <li>Attack-defense mode remains limited to approved lab targets and scenario fixtures.</li>
              <li>Endpoints resembling production are blocked before any run is executed.</li>
              <li>Every run receives an append-only audit trail with hash-linked event history.</li>
              <li>Reports are exportable without enabling direct interaction with external systems.</li>
            </ul>
          </SectionCard>

          <SectionCard title="Reference counts" description="Quick glance at current inventory and stored history.">
            <div className="settings-stats">
              <div>
                <Activity size={16} />
                <span>{runs.length} stored runs</span>
              </div>
              <div>
                <Layers3 size={16} />
                <span>{profiles.length} assessment profiles</span>
              </div>
              <div>
                <Shield size={16} />
                <span>{assets.length} approved assets</span>
              </div>
            </div>
          </SectionCard>

          <SectionCard
            title="Framework mappings"
            description="Control frameworks currently exposed by the backend catalog."
          >
            <div className="catalog-grid">
              {frameworks.map((framework) => (
                <article key={framework.id} className="catalog-card">
                  <div className="catalog-card__header">
                    <strong>{framework.short_name}</strong>
                    <span className="pill">{framework.version}</span>
                  </div>
                  <p>{framework.name}</p>
                  <small>{framework.primary_use}</small>
                </article>
              ))}
            </div>
          </SectionCard>

          <SectionCard
            title="Agent roles"
            description="Parallel assessment roles currently exposed by the coordinator catalog."
          >
            <div className="catalog-grid">
              {agentRoles.map((role) => (
                <article key={role.id} className="catalog-card">
                  <div className="catalog-card__header">
                    <strong>{role.title}</strong>
                    <span className="pill">{role.id}</span>
                  </div>
                  <p>{role.focus}</p>
                </article>
              ))}
            </div>
          </SectionCard>
        </section>
      ) : null}
    </main>
  )
}

export default App
