import type { AgentHealth, ReportSummary, SecurityEvent } from '../types';

const now = Date.now();
const ago = (minutes: number) => new Date(now - minutes * 60_000).toISOString();

export const demoEvents: SecurityEvent[] = [
  {
    ingest_id: -1, event_id: 'demo-suricata-001', agent_id: 'web-01', observed_at: ago(4),
    payload: { event_type: 'alert', severity: 1, src_ip: '203.0.113.45', dest_ip: '10.20.0.15', dest_port: 443, rule_name: 'ET WEB_SERVER Possible CVE Exploit Attempt', host: { host_id: 'demo-web-01', hostname: 'web-01' }, source: { kind: 'suricata', product: 'suricata', stream: 'eve.json' }, attributes: { signature_id: 2024897, category: 'Web Application Attack' } },
  },
  {
    ingest_id: -2, event_id: 'demo-crowdsec-002', agent_id: 'api-01', observed_at: ago(11),
    payload: { event_type: 'crowdsec_alert', severity: 1, src_ip: '198.51.100.27', dest_ip: '10.20.0.21', dest_port: 22, rule_name: 'crowdsecurity/ssh-bf', host: { host_id: 'demo-api-01', hostname: 'api-01' }, source: { kind: 'crowdsec', product: 'crowdsec', stream: 'alerts' }, attributes: { scenario: 'ssh brute force', decisions: ['ban · 4 h'] } },
  },
  {
    ingest_id: -3, event_id: 'demo-auth-003', agent_id: 'api-01', observed_at: ago(17),
    payload: { event_type: 'auth_failure', severity: 2, src_ip: '198.51.100.27', dest_ip: null, dest_port: null, rule_name: 'OpenSSH: autenticación fallida', host: { host_id: 'demo-api-01', hostname: 'api-01' }, source: { kind: 'auth', product: 'auth', stream: 'auth.log' }, attributes: { user: 'admin', method: 'publickey' } },
  },
  {
    ingest_id: -4, event_id: 'demo-nginx-004', agent_id: 'web-01', observed_at: ago(29),
    payload: { event_type: 'web_request', severity: 2, src_ip: '192.0.2.88', dest_ip: '10.20.0.15', dest_port: 443, rule_name: 'GET /.env · HTTP 403', host: { host_id: 'demo-web-01', hostname: 'web-01' }, source: { kind: 'web', product: 'nginx', stream: 'access.log' }, attributes: { path: '/.env', status: 403, user_agent: 'ExampleScanner/1.0' } },
  },
  {
    ingest_id: -5, event_id: 'demo-suricata-005', agent_id: 'web-01', observed_at: ago(46),
    payload: { event_type: 'alert', severity: 3, src_ip: '192.0.2.143', dest_ip: '10.20.0.15', dest_port: 443, rule_name: 'ET POLICY Suspicious inbound connection', host: { host_id: 'demo-web-01', hostname: 'web-01' }, source: { kind: 'suricata', product: 'suricata', stream: 'eve.json' }, attributes: { signature_id: 2027758, category: 'Potentially Bad Traffic' } },
  },
  {
    ingest_id: -6, event_id: 'demo-dns-006', agent_id: 'api-01', observed_at: ago(73),
    payload: { event_type: 'dns_query', severity: null, src_ip: '10.20.0.21', dest_ip: '1.1.1.1', dest_port: 53, rule_name: 'Consulta DNS · api.example.test', host: { host_id: 'demo-api-01', hostname: 'api-01' }, source: { kind: 'dns', product: 'dnsmasq', stream: 'syslog' }, attributes: { domain: 'api.example.test', record_type: 'A', answer: '192.0.2.20' } },
  },
];

const sources = (items: Array<[string, number]>) => items.map(([source_id, events_parsed]) => ({ source_id, status: 'healthy', lines_read: events_parsed + 2, events_parsed, parse_errors: 0, last_event_at: ago(4), message: null }));

export const demoAgents: AgentHealth[] = [
  { agent_id: 'web-01', status: 'healthy', last_seen_at: ago(1), last_polled_at: ago(1), last_error: null, cursor: 128, health: { queue_depth: 0, dropped_events: 0, sources: sources([['suricata-eve', 42], ['nginx-access', 18], ['nginx-error', 3], ['ufw', 2]]) } },
  { agent_id: 'api-01', status: 'healthy', last_seen_at: ago(2), last_polled_at: ago(2), last_error: null, cursor: 94, health: { queue_depth: 1, dropped_events: 0, sources: sources([['crowdsec', 13], ['auth-system', 9], ['dnsmasq', 27]]) } },
];

export function withDemoSummary(summary: ReportSummary, hostId?: string): ReportSummary {
  const webHost = hostId === 'web-01';
  const apiHost = hostId === 'api-01';
  const hostMetrics = hostId ? {
    events: webHost ? 133 : 115,
    alerts: webHost ? 17 : 14,
    critical: webHost ? 1 : 1,
    auth: webHost ? 0 : 19,
    web: webHost ? 61 : 0,
    firewall: webHost ? 5 : 4,
    dns: webHost ? 34 : 39,
  } : null;
  return {
    ...summary,
    sensor_health: { ...summary.sensor_health, agents: hostId ? demoAgents.filter((agent) => agent.agent_id === hostId) : demoAgents },
    recent_critical_events: demoEvents.filter((event) => event.payload.severity === 1 && (!hostId || event.agent_id === hostId)),
    volume_and_severity: { ...summary.volume_and_severity, events: hostMetrics?.events ?? 248, security_alerts: hostMetrics?.alerts ?? 31, hosts: hostId ? 1 : 2, by_severity: [{ severity: 1, count: hostMetrics?.critical ?? 2 }, { severity: 2, count: hostId ? 4 : 8 }, { severity: 3, count: hostId ? 10 : 21 }], top_rules: [{ rule_name: 'crowdsecurity/ssh-bf', count: apiHost ? 12 : hostId ? 0 : 12 }, { rule_name: 'ET WEB_SERVER Possible CVE Exploit Attempt', count: webHost ? 8 : hostId ? 0 : 8 }, { rule_name: 'OpenSSH: autenticación fallida', count: apiHost ? 6 : hostId ? 0 : 6 }].filter((rule) => rule.count > 0) },
    authentication_and_system: { ...summary.authentication_and_system, events: hostMetrics?.auth ?? 19, failed_logins: apiHost ? 7 : hostId ? 0 : 7, successful_logins: apiHost ? 10 : hostId ? 0 : 10, privilege_escalations: apiHost ? 1 : hostId ? 0 : 1, service_errors: apiHost ? 1 : hostId ? 0 : 1, correlated_ips: apiHost ? 1 : hostId ? 0 : 1 },
    web: { ...summary.web, events: hostMetrics?.web ?? 61, requests: hostId ? (webHost ? 54 : 0) : 54, http_errors: hostId ? (webHost ? 12 : 0) : 12, correlated_ips: hostId ? (webHost ? 2 : 0) : 2, status_codes: webHost || !hostId ? [{ status: '403', count: 7 }, { status: '404', count: 3 }, { status: '401', count: 2 }] : [], top_paths: webHost || !hostId ? [{ path: '/.env', count: 8 }, { path: '/wp-login.php', count: 6 }, { path: '/api/login', count: 5 }] : [], top_user_agents: webHost || !hostId ? [{ user_agent: 'ExampleScanner/1.0', count: 11 }] : [] },
    firewall: { ...summary.firewall, decisions: hostMetrics?.firewall ?? 9, active_decisions: hostId ? (apiHost ? 2 : 2) : 4, expired_decisions: hostId ? (apiHost ? 2 : 3) : 5, decisions_without_expiry: 0, nginx_blocks_observed: hostId ? (webHost ? 6 : 0) : 6, nginx_403_responses: hostId ? (webHost ? 7 : 0) : 7, nginx_decision_correlated_ips: hostId ? (webHost ? 2 : 0) : 2, bouncer_errors: 0, crowdsec_engine_errors: 0, bouncer_actions: [{ action: 'ban', count: hostMetrics?.firewall ?? 9 }] },
    dns: { ...summary.dns, events: hostMetrics?.dns ?? 73, queries: hostId ? (apiHost ? 34 : 29) : 64, responses: hostId ? 9 : 9, errors: 0, domains: hostId ? (apiHost ? 13 : 9) : 22, hosts: 1, top_domains: apiHost || !hostId ? [{ domain: 'api.example.test', count: 18 }, { domain: 'updates.example.test', count: 12 }] : [], query_types: apiHost || !hostId ? [{ query_type: 'A', count: 42 }, { query_type: 'AAAA', count: 15 }, { query_type: 'TXT', count: 7 }] : [], top_hosts: [{ hostname: hostId ?? 'api-01', count: hostMetrics?.dns ?? 39 }] },
  };
}
