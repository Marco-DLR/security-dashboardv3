import type { AgentHealth, ReportSummary, SecurityEvent } from './types';

async function request<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal, headers: { Accept: 'application/json' } });
  if (!response.ok) throw new Error(`Error de API (${response.status})`);
  return response.json() as Promise<T>;
}

export const api = {
  agents: (signal?: AbortSignal) => request<{ agents: AgentHealth[] }>('/api/v1/agents', signal),
  events: (signal?: AbortSignal) => request<{ events: SecurityEvent[]; next_cursor: number }>('/api/v1/events?limit=100', signal),
  summary: (signal?: AbortSignal) => request<ReportSummary>('/api/v1/reports/summary', signal),
  health: (signal?: AbortSignal) => request<{ status: string }>('/readyz', signal),
};
