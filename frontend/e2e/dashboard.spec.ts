import { expect, test } from '@playwright/test'

const dashboardPayload = {
  metrics: [
    { label: 'Assets', value: 3, trend: 'stable' },
    { label: 'Profiles', value: 3, trend: 'stable' },
    { label: 'Active runs', value: 1, trend: 'watch' },
    { label: 'High-risk findings', value: 2, trend: 'prioritize' },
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
    { severity: 'critical', count: 0 },
    { severity: 'high', count: 2 },
    { severity: 'medium', count: 1 },
    { severity: 'low', count: 1 },
  ],
  guardrails: {
    lab_only: true,
    blocked_patterns: ['prod'],
    max_parallel_agents: 4,
  },
}

test.beforeEach(async ({ page }) => {
  await page.route('http://127.0.0.1:8400/api/**', async (route) => {
    const url = route.request().url()
    if (url.endsWith('/dashboard')) {
      await route.fulfill({ json: dashboardPayload })
      return
    }
    if (url.endsWith('/assets')) {
      await route.fulfill({
        json: [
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
        ],
      })
      return
    }
    if (url.endsWith('/profiles')) {
      await route.fulfill({
        json: [
          {
            id: 'profile-1',
            name: 'Layered Defense Review',
            mode: 'layered_defense',
            description: 'Layered control mapping',
            max_parallel_agents: 4,
            control_frameworks: ['NIST CSF'],
            include_attack_simulation: false,
            include_layered_view: true,
            guidance: {},
          },
        ],
      })
      return
    }
    if (url.endsWith('/runs')) {
      await route.fulfill({ json: dashboardPayload.recent_runs })
      return
    }
    if (url.endsWith('/settings')) {
      await route.fulfill({
        json: {
          app_name: 'Sentinel Defense Lab',
          app_version: '1.0.0',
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
        },
      })
      return
    }
    if (url.endsWith('/catalog/modes')) {
      await route.fulfill({
        json: [
          {
            id: 'layered_defense',
            title: 'Layered Defense',
            description: 'Layered control mapping',
            safe_scope: 'lab_only',
          },
        ],
      })
      return
    }
    if (url.endsWith('/catalog/frameworks')) {
      await route.fulfill({
        json: [
          {
            id: 'nist_csf',
            name: 'NIST Cybersecurity Framework',
            short_name: 'NIST CSF',
            version: '2.0-aligned mapping',
            description: 'Executive and capability mapping.',
            primary_use: 'Executive reporting',
          },
        ],
      })
      return
    }
    if (url.endsWith('/catalog/agent-roles')) {
      await route.fulfill({
        json: [
          {
            id: 'SiteAgent',
            title: 'Site Agent',
            focus: 'Web exposure and admin path review.',
          },
        ],
      })
      return
    }
    if (url.includes('/runs/run-1')) {
      await route.fulfill({
        json: {
          ...dashboardPayload.recent_runs[0],
          asset: {
            id: 'asset-1',
            name: 'Customer Portal Lab',
            asset_type: 'site',
            owner: 'Web Team',
            criticality: 'high',
            environment: 'lab',
            summary: 'Synthetic web target.',
            created_at: '2026-04-14T09:00:00Z',
            lab_targets: [],
          },
          lab_target: {
            id: 'target-1',
            asset_id: 'asset-1',
            target_kind: 'site',
            display_name: 'portal-lab-web-01',
            endpoint: 'https://portal-lab.internal',
            is_lab_environment: true,
            allowlisted: true,
            connection_details: {},
            notes: '',
            created_at: '2026-04-14T09:00:00Z',
          },
          profile: {
            id: 'profile-1',
            name: 'Layered Defense Review',
            mode: 'layered_defense',
            description: 'Layered control mapping',
            max_parallel_agents: 4,
            control_frameworks: ['NIST CSF'],
            include_attack_simulation: false,
            include_layered_view: true,
            guidance: {},
          },
          findings: [],
          defense_plan: {
            executive_summary: 'Customer Portal Lab completed in layered_defense mode.',
            markdown: '# Sentinel Defense Lab Report',
            plan_json: {
              actions: [],
              executive_summary: 'Customer Portal Lab completed in layered_defense mode.',
              findings_by_layer: {},
              frameworks: ['NIST CSF'],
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
        },
      })
      return
    }
    await route.fulfill({ status: 404, json: { detail: 'Unhandled route' } })
  })
})

test('renders dashboard shell and recent metrics', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Sentinel Defense Lab' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Layered Defense' })).toBeVisible()
  await expect(page.getByText('Completed run summary.')).toBeVisible()
  await expect(page.getByText('Release 1.0.0')).toBeVisible()
  await expect(page.getByText('NIST CSF')).toBeVisible()
  await expect(page.getByRole('tab', { name: 'Findings' })).toBeVisible()

  await page.getByRole('tab', { name: 'Runs' }).click()
  await expect(page.getByText('4 parallel roles requested')).toBeVisible()
  await expect(page.getByText('Roles In This Run')).toBeVisible()
  await expect(page.locator('.run-insight-card strong').filter({ hasText: 'SiteAgent' })).toBeVisible()
})
