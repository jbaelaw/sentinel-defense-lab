import { act, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'

import App from './App'

const dashboardResponse = {
  metrics: [
    { label: 'Assets', value: 3, trend: 'stable' },
    { label: 'Profiles', value: 3, trend: 'stable' },
    { label: 'Active runs', value: 1, trend: 'watch' },
    { label: 'High-risk findings', value: 4, trend: 'prioritize' },
  ],
  recent_runs: [
    {
      id: 'run-1',
      asset_id: 'asset-1',
      lab_target_id: 'target-1',
      profile_id: 'profile-1',
      mode: 'layered_defense',
      status: 'completed',
      requested_agents: 4,
      operator_notes: '',
      summary: 'Completed run summary.',
      overall_risk: 'high',
      guardrail_status: 'passed',
      created_at: '2026-04-14T09:00:00Z',
      started_at: '2026-04-14T09:00:01Z',
      completed_at: '2026-04-14T09:00:03Z',
    },
  ],
  risk_distribution: [
    { severity: 'critical', count: 1 },
    { severity: 'high', count: 3 },
    { severity: 'medium', count: 2 },
    { severity: 'low', count: 1 },
  ],
  guardrails: {
    lab_only: true,
    blocked_patterns: ['prod'],
    max_parallel_agents: 4,
  },
}

const assetsResponse = [
  {
    id: 'asset-1',
    name: 'Customer Portal Lab',
    asset_type: 'site',
    owner: 'Web Team',
    criticality: 'high',
    environment: 'lab',
    summary: 'Synthetic web target.',
    created_at: '2026-04-14T09:00:00Z',
    lab_targets: [
      {
        id: 'target-1',
        asset_id: 'asset-1',
        target_kind: 'site',
        display_name: 'portal-lab-web-01',
        endpoint: 'https://portal-lab.internal',
        is_lab_environment: true,
        allowlisted: true,
        connection_details: { scenario_catalog: ['credential_abuse'] },
        notes: '',
        created_at: '2026-04-14T09:00:00Z',
      },
    ],
  },
]

const profilesResponse = [
  {
    id: 'profile-1',
    name: 'Layered Defense Review',
    mode: 'layered_defense',
    description: 'Layered defense profile.',
    max_parallel_agents: 4,
    control_frameworks: ['NIST CSF', 'CIS Controls', 'OWASP ASVS'],
    include_attack_simulation: false,
    include_layered_view: true,
    guidance: {},
  },
]

const frameworksResponse = [
  {
    id: 'nist_csf',
    name: 'NIST Cybersecurity Framework',
    short_name: 'NIST CSF',
    version: '2.0-aligned mapping',
    description: 'Executive and capability mapping.',
    primary_use: 'Executive reporting',
  },
]

const agentRolesResponse = [
  {
    id: 'SiteAgent',
    title: 'Site Agent',
    focus: 'Web exposure and admin path review.',
  },
]

const runDetailResponse = {
  ...dashboardResponse.recent_runs[0],
  asset: assetsResponse[0],
  lab_target: assetsResponse[0].lab_targets[0],
  profile: profilesResponse[0],
  findings: [
    {
      id: 'finding-1',
      ordinal: 1,
      agent_role: 'SiteAgent',
      title: 'Administrative interface is exposed inside the lab path',
      description: 'The lab target keeps an administrative surface reachable.',
      severity: 'high',
      confidence: 'high',
      layer: 'application',
      affected_surface: 'admin-interface',
      recommendation: 'Move the administrative interface behind a dedicated access gateway.',
      rationale: 'Privileged surfaces should remain separated.',
      evidence_items: [
        {
          id: 'evidence-1',
          source_type: 'target_profile',
          title: 'Admin surface exposure',
          content: 'admin_panel_exposed=true',
          content_type: 'text/plain',
          extra: {},
          created_at: '2026-04-14T09:00:00Z',
        },
      ],
      control_mappings: [
        {
          framework: 'OWASP ASVS',
          control_id: 'V14.4',
          title: 'Administrative interface hardening',
          description: 'Restrict admin surfaces.',
          priority: 'high',
        },
      ],
    },
  ],
  defense_plan: {
    executive_summary: 'Customer Portal Lab completed in layered_defense mode with 1 findings.',
    markdown: '# Sentinel Defense Lab Report: Customer Portal Lab',
    plan_json: {
      actions: [
        {
          title: 'Administrative interface is exposed inside the lab path',
          layer: 'application',
          priority: 'immediate',
          recommendation: 'Move the administrative interface behind a dedicated access gateway.',
          owner_hint: 'Application Security',
        },
      ],
      executive_summary: 'Customer Portal Lab completed in layered_defense mode with 1 findings.',
      findings_by_layer: { application: 1 },
      frameworks: ['NIST CSF', 'CIS Controls', 'OWASP ASVS'],
      mode: 'layered_defense',
    },
  },
  events: [
    {
      position: 0,
      event_type: 'run_requested',
      actor: 'operator',
      payload: {},
      prev_hash: '0'.repeat(64),
      event_hash: 'a'.repeat(64),
      created_at: '2026-04-14T09:00:00Z',
    },
    {
      position: 1,
      event_type: 'agent_dispatched',
      actor: 'SiteAgent',
      payload: { role: 'SiteAgent' },
      prev_hash: 'a'.repeat(64),
      event_hash: 'b'.repeat(64),
      created_at: '2026-04-14T09:00:01Z',
    },
  ],
}

describe('App', () => {
  const fetchMock = vi.fn<(input: RequestInfo | URL) => Promise<Response>>()

  beforeEach(() => {
    fetchMock.mockImplementation(async (input) => {
      const url = String(input)

      if (url.endsWith('/api/dashboard')) {
        return Response.json(dashboardResponse)
      }
      if (url.endsWith('/api/assets')) {
        return Response.json(assetsResponse)
      }
      if (url.endsWith('/api/profiles')) {
        return Response.json(profilesResponse)
      }
      if (url.endsWith('/api/runs')) {
        return Response.json(dashboardResponse.recent_runs)
      }
      if (url.endsWith('/api/settings')) {
        return Response.json({
          app_name: 'Sentinel Defense Lab',
          app_version: '1.0.5',
          release_series: '1.0',
          safe_scope: 'Lab-only simulation',
          max_parallel_agents: 4,
          max_parallel_runs: 4,
          demo_reset_enabled: true,
          frontend_origins: ['http://127.0.0.1:5173'],
          blocked_patterns: ['prod'],
          supported_report_formats: ['markdown', 'json', 'pdf'],
          llm_provider: 'mock',
          llm_model: 'gpt-4o-mini',
          agent_max_steps: 40,
        })
      }
      if (url.endsWith('/api/catalog/modes')) {
        return Response.json([
          {
            id: 'layered_defense',
            title: 'Layered Defense',
            description: 'Layered control mapping',
            safe_scope: 'lab_only',
          },
        ])
      }
      if (url.endsWith('/api/catalog/frameworks')) {
        return Response.json(frameworksResponse)
      }
      if (url.endsWith('/api/catalog/agent-roles')) {
        return Response.json(agentRolesResponse)
      }
      if (url.includes('/api/runs/run-1')) {
        return Response.json(runDetailResponse)
      }
      return Response.json({ detail: `Unhandled ${url}` }, { status: 404 })
    })

    vi.stubGlobal('fetch', fetchMock)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('renders dashboard metrics and run findings', async () => {
    render(<App />)

    await waitFor(() => {
      expect(screen.getByText('Sentinel Defense Lab')).toBeInTheDocument()
    })

    expect(screen.getByText('Layered Defense')).toBeInTheDocument()
    expect(screen.getByText('Completed run summary.')).toBeInTheDocument()
    expect(screen.getByText('Release 1.0.5')).toBeInTheDocument()
    expect(screen.getByText('NIST CSF')).toBeInTheDocument()

    const tab = screen.getByRole('tab', { name: 'Findings' })
    await act(async () => { tab.click() })

    await waitFor(() => {
      expect(screen.getByText('Administrative interface is exposed inside the lab path')).toBeInTheDocument()
      expect(screen.getByText('Move the administrative interface behind a dedicated access gateway.')).toBeInTheDocument()
    })

    const runsTab = screen.getByRole('tab', { name: 'Runs' })
    await act(async () => { runsTab.click() })

    await waitFor(() => {
      expect(screen.getByText('4 parallel roles requested')).toBeInTheDocument()
      expect(screen.getByText('Roles In This Run')).toBeInTheDocument()
      expect(screen.getAllByText('SiteAgent').length).toBeGreaterThan(0)
    })
  })
})
