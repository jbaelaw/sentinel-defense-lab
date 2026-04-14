import type {
  AgentRoleDescriptor,
  AppSettings,
  Asset,
  AssessmentProfile,
  DashboardResponse,
  FrameworkDescriptor,
  ModeDescriptor,
  RunDetail,
  RunSummary,
} from '../types'

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8400'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const { headers, ...rest } = init ?? {}
  const response = await fetch(`${API_BASE}${path}`, {
    ...rest,
    headers: {
      'Content-Type': 'application/json',
      ...(headers ?? {}),
    },
  })

  if (!response.ok) {
    let detail = 'Request failed'
    try {
      const payload = (await response.json()) as { detail?: string }
      detail = payload.detail ?? detail
    } catch {
      // Ignore JSON parse failures and keep the generic message.
    }
    throw new Error(detail)
  }

  return (await response.json()) as T
}

export const apiBaseUrl = API_BASE

export const api = {
  getDashboard: () => request<DashboardResponse>('/api/dashboard'),
  getAssets: () => request<Asset[]>('/api/assets'),
  getProfiles: () => request<AssessmentProfile[]>('/api/profiles'),
  getRuns: () => request<RunSummary[]>('/api/runs'),
  getRun: (runId: string) => request<RunDetail>(`/api/runs/${runId}`),
  getSettings: () => request<AppSettings>('/api/settings'),
  getModes: () => request<ModeDescriptor[]>('/api/catalog/modes'),
  getFrameworks: () => request<FrameworkDescriptor[]>('/api/catalog/frameworks'),
  getAgentRoles: () => request<AgentRoleDescriptor[]>('/api/catalog/agent-roles'),
  resetDemo: () => request<{ status: string }>('/api/demo/reset', { method: 'POST' }),
  createAsset: (payload: Record<string, unknown>) =>
    request<Asset>('/api/assets', { method: 'POST', body: JSON.stringify(payload) }),
  createRun: (payload: Record<string, unknown>) =>
    request<RunSummary>('/api/runs', { method: 'POST', body: JSON.stringify(payload) }),
  reportUrl: (runId: string, format: string) =>
    `${API_BASE}/api/runs/${runId}/report?format=${format}`,
}
