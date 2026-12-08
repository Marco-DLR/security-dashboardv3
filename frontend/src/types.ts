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

export type ReportSummary = {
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
  sensor_health: { agents: AgentHealth[] };
};
