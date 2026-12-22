export type SourcePage = 'authentication' | 'web' | 'telemetry' | 'firewall' | 'dns' | 'threat_intel';
export type Page = 'overview' | 'events' | 'hosts' | 'reports' | 'information' | 'whitelist' | 'crowdsec' | SourcePage;

export type AgentHealth = {
  agent_id: string;
  status: 'healthy' | 'degraded' | 'offline' | 'unknown' | string;
  last_seen_at: string | null;
  last_polled_at: string | null;
  last_error: string | null;
  cursor: number;
  health: {
    queue_depth?: number;
    dropped_events?: number;
    sources?: Array<{
      source_id: string;
      status: string;
      lines_read: number;
      events_parsed: number;
      parse_errors: number;
      last_event_at: string | null;
      message: string | null;
    }>;
  };
};

export type SecurityEvent = {
  ingest_id: number;
  event_id: string;
  agent_id: string;
  observed_at: string | null;
  payload: {
    event_type: string;
    severity: number | null;
    src_ip: string | null;
    dest_ip: string | null;
    dest_port: number | null;
    rule_name: string | null;
    host: { host_id: string; hostname: string };
    source: { kind: string; product: string; stream: string | null };
    attributes: Record<string, unknown>;
  };
};

export type MonthlyReport = {
  section_id: string;
  host_id?: string;
  title: string;
  period: string;
  starts_at: string;
  ends_at: string;
  generated_at: string;
  events: number;
  hosts: number;
  security_alerts: number;
  critical_events: number;
  by_severity: Array<{ severity: number; count: number }>;
  event_types: Array<{ event_type: string; count: number }>;
  top_rules: Array<{ rule_name: string; count: number }>;
  top_ips: Array<{ ip: string; count: number }>;
  daily_volume: Array<{ day: string; events: number }>;
  sources: Array<{ product: string; events: number }>;
  recent_events: Array<{ event_id: string; agent_id: string; host_id: string; hostname: string; observed_at: string | null; event_type: string; severity: number | null; rule_name: string | null; src_ip: string | null; attributes: Record<string, unknown> }>;
};

export type ActiveDecision = {
  host_id: string;
  hostname: string;
  target: string;
  type: string;
  scenario: string | null;
  country: string | null;
  as_name: string | null;
  observed_at: string | null;
  expires_at: string;
  alerts: number;
};

export type WhitelistEntry = {
  network: string;
  note: string;
  created_at: string;
  discarded_events: number;
  last_discarded_at: string | null;
};

export type ReportSummary = {
  summary_generated_at?: string;
  recent_critical_events: SecurityEvent[];
  volume_and_severity: {
    events: number;
    security_alerts: number;
    hosts: number;
    by_severity: Array<{ severity: number; count: number }>;
    top_rules: Array<{ rule_name: string; count: number }>;
  };
  effectiveness_and_response: { status: string; note: string };
  impact_and_correlation: { shared_suricata_crowdsec_ips: number; auth_correlation: string };
  authentication_and_system: { events: number; failed_logins: number; successful_logins: number; privilege_escalations: number; service_errors: number; correlated_ips: number };
  web: { events: number; requests: number; http_errors: number; correlated_ips: number; status_codes: Array<{ status: string; count: number }>; top_paths: Array<{ path: string; count: number }>; top_user_agents: Array<{ user_agent: string; count: number }> };
  host_telemetry: { samples: number; latest: Array<{ host_id: string; hostname: string; observed_at: string | null; metrics: Record<string, any> }> };
  firewall: { decisions: number; active_decisions: number; expired_decisions: number; decisions_without_expiry: number; nginx_blocks_observed: number; nginx_403_responses: number; nginx_decision_correlated_ips: number; bouncer_errors: number; crowdsec_engine_errors: number; bouncer_actions: Array<{ action: string | null; count: number }>; ufw_hosts: Array<{ host_id: string; hostname: string; observed_at: string | null; enabled: boolean | null; rule_count: number; rules: Array<{ number: number; family: string; action: string; protocol: string; ports: string; source: string; source_port: string; destination: string; direction: string; application: string | null; comment: string | null }> }> };
  dns: { events: number; queries: number; responses: number; errors: number; domains: number; hosts: number; top_domains: Array<{ domain: string; count: number }>; query_types: Array<{ query_type: string; count: number }>; top_hosts: Array<{ hostname: string; count: number }> };
  threat_intel: { provider: string; status: string; last_synced_at: string | null; indicators: number; matched_indicators: number; matched_events: number; affected_hosts: number; last_error: string | null; top_countries: Array<{ country: string; count: number; ips: number }>; top_asns: Array<{ as_number: string; as_name: string | null; count: number; ips: number }>; matches: Array<{ indicator: string; indicator_type: string; value: string; threat_type: string | null; malware: string | null; confidence: number | null; first_seen: string | null; last_seen: string | null; reference: string | null; event_count: number; host_count: number; last_observed_at: string | null; hostname: string | null; country: string | null; as_number: string | null; as_name: string | null }> };
  sensor_health: { agents: AgentHealth[] };
};
