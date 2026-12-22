import type { ActiveDecision, AgentHealth, MonthlyReport, ReportSummary, SecurityEvent, WhitelistEntry } from './types';

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`Error de API (${status})`);
  }
}

async function request<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal, headers: { Accept: 'application/json' } });
  if (!response.ok) throw new ApiError(response.status);
  return response.json() as Promise<T>;
}

async function changeWhitelist(path: string, init: RequestInit) {
  const response = await fetch(`/api/v1/whitelist${path}`, init);
  if (response.ok) return;
  const body = await response.json().catch(() => null) as { detail?: unknown } | null;
  throw new Error(typeof body?.detail === 'string' ? body.detail : `Error al guardar la whitelist (${response.status})`);
}

export const api = {
  activeDecisions: (hostId?: string, signal?: AbortSignal) => request<{ decisions: ActiveDecision[]; total: number; server_time: string }>(`/api/v1/crowdsec/decisions${hostId ? `?host_id=${encodeURIComponent(hostId)}` : ''}`, signal),
  crowdsecEvents: ({ limit, before, hostId, eventTypes }: { limit: number; before?: number; hostId?: string; eventTypes?: string[] }, signal?: AbortSignal) => {
    const params = new URLSearchParams({ limit: String(limit), latest: 'true', product_prefix: 'crowdsec' });
    if (before) params.set('before', String(before));
    if (hostId) params.set('host_id', hostId);
    eventTypes?.forEach((type) => params.append('event_type', type));
    return request<{ events: SecurityEvent[] }>(`/api/v1/events?${params.toString()}`, signal);
  },
  whitelist: (signal?: AbortSignal) => request<{ entries: WhitelistEntry[] }>('/api/v1/whitelist', signal),
  addToWhitelist: (network: string, note: string) => changeWhitelist('', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ network, note }) }),
  removeFromWhitelist: (network: string) => changeWhitelist(`?network=${encodeURIComponent(network)}`, { method: 'DELETE' }),
  agents: (signal?: AbortSignal) => request<{ agents: AgentHealth[] }>('/api/v1/agents', signal),
  events: (signal?: AbortSignal, sourceKinds?: string[], limit = 100, hostId?: string) => {
    const params = new URLSearchParams({ limit: String(limit), latest: 'true' });
    if (hostId) params.set('host_id', hostId);
    sourceKinds?.forEach((kind) => params.append('source_kind', kind));
    return request<{ events: SecurityEvent[]; next_cursor: number }>(`/api/v1/events?${params.toString()}`, signal);
  },
  summary: (signal?: AbortSignal, hostId?: string) => request<ReportSummary>(`/api/v1/reports/summary${hostId ? `?host_id=${encodeURIComponent(hostId)}` : ''}`, signal),
  monthlyReport: async (sectionId: string, period: string, signal?: AbortSignal) => {
    const response = await fetch(`/api/v1/reports/${encodeURIComponent(sectionId)}/${encodeURIComponent(period)}`, { signal, headers: { Accept: 'application/json' } });
    if (response.status === 404) return null;
    if (!response.ok) throw new Error(`Error al cargar el reporte (${response.status})`);
    return response.json() as Promise<MonthlyReport>;
  },
  generateMonthlyReport: async (sectionId: string, period: string, signal?: AbortSignal) => {
    const response = await fetch(`/api/v1/reports/${encodeURIComponent(sectionId)}/${encodeURIComponent(period)}`, { method: 'POST', signal, headers: { Accept: 'application/json' } });
    if (!response.ok) throw new Error(`Error al generar el reporte (${response.status})`);
    return response.json() as Promise<MonthlyReport>;
  },
  hostMonthlyReport: async (hostId: string, period: string, signal?: AbortSignal, sectionId = 'general') => {
    const path = sectionId === 'general'
      ? `/api/v1/reports/hosts/${encodeURIComponent(hostId)}/${encodeURIComponent(period)}`
      : `/api/v1/reports/hosts/${encodeURIComponent(hostId)}/sections/${encodeURIComponent(sectionId)}/${encodeURIComponent(period)}`;
    const response = await fetch(path, { signal, headers: { Accept: 'application/json' } });
    if (response.status === 404) return null;
    if (!response.ok) throw new Error(`Error al cargar el reporte del servidor (${response.status})`);
    return response.json() as Promise<MonthlyReport>;
  },
  generateHostMonthlyReport: async (hostId: string, period: string, sectionId = 'general') => {
    const path = sectionId === 'general'
      ? `/api/v1/reports/hosts/${encodeURIComponent(hostId)}/${encodeURIComponent(period)}`
      : `/api/v1/reports/hosts/${encodeURIComponent(hostId)}/sections/${encodeURIComponent(sectionId)}/${encodeURIComponent(period)}`;
    const response = await fetch(path, { method: 'POST', headers: { Accept: 'application/json' } });
    if (!response.ok) throw new Error(`Error al generar el reporte del servidor (${response.status})`);
    return response.json() as Promise<MonthlyReport>;
  },
  savedReportPeriods: (sectionId: string, hostId?: string, signal?: AbortSignal) => {
    const params = new URLSearchParams({ section_id: sectionId });
    if (hostId) params.set('host_id', hostId);
    return request<{ periods: Array<{ period: string; generated_at: string | null }> }>(`/api/v1/reports/saved-periods?${params.toString()}`, signal);
  },
  health: (signal?: AbortSignal) => request<{ status: string }>('/readyz', signal),
};
