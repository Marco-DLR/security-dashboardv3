import { Activity, CircleCheck, Server, ShieldAlert, ShieldCheck, Siren } from 'lucide-react';
import { useState } from 'react';
import type { ReportSummary } from '../types';
import { MonthlyReport } from '../components/MonthlyReport';

export function Reports({ summary, demoMode = false }: { summary: ReportSummary; demoMode?: boolean }) {
  const hosts = summary.sensor_health.agents;
  const [selectedHost, setSelectedHost] = useState(hosts[0]?.agent_id ?? '');
  const blocks = [
    { title: 'Volumen y severidad', icon: Siren, description: `${summary.volume_and_severity.events.toLocaleString('es-MX')} eventos de ${summary.volume_and_severity.hosts} hosts.`, state: 'Disponible' },
    { title: 'Efectividad y respuesta', icon: ShieldCheck, description: `${summary.effectiveness_and_response.note} ${summary.firewall.nginx_blocks_observed} bloqueos observados en Nginx.`, state: summary.effectiveness_and_response.status === 'available' ? 'Parcial' : 'Pendiente de bouncers' },
    { title: 'Impacto y correlación', icon: ShieldAlert, description: `${summary.impact_and_correlation.shared_suricata_crowdsec_ips} IPs compartidas entre Suricata y CrowdSec; ${summary.authentication_and_system.correlated_ips} IPs con fallos de auth/red; ${summary.web.correlated_ips} IPs con respuesta web y alerta relacionada; ${summary.dns.queries} consultas DNS de ${summary.dns.hosts} clientes; ${summary.threat_intel.matched_indicators} IOCs con coincidencia local.`, state: summary.authentication_and_system.events || summary.web.events || summary.firewall.decisions || summary.dns.events || summary.threat_intel.matched_indicators ? 'Parcial' : 'En espera de fuentes' },
    { title: 'Salud de sensores', icon: Activity, description: `${summary.sensor_health.agents.length} agentes reportan estado al hub.`, state: 'Disponible' },
  ];
  return <div className="page-stack">
    <section className="welcome-row"><div><h1>Reportes mensuales</h1><p>Genera, guarda y vuelve a cargar un reporte para el mes que selecciones.</p></div><div className="range-chip"><CircleCheck size={15} /><span>El reporte general reúne todas las fuentes</span></div></section>
    <MonthlyReport sectionId="general" title="Reporte general" demoMode={demoMode} />
    <div className="report-context-heading"><h2>Cobertura acumulada</h2><p>Indicadores generales desde que comenzaron a recibirse eventos; no están limitados al mes del reporte anterior.</p></div>
    <section className="report-block-grid">{blocks.map(({ title, icon: Icon, description, state }) => <article className="panel report-block" key={title}><span className="report-icon"><Icon size={19} /></span><h2>{title}</h2><p>{description}</p><div className="report-state"><span className={state === 'Disponible' ? 'state-check' : 'state-pending'} />{state}</div></article>)}</section>
    <section className="host-report-section">
      <div className="host-report-heading"><div><span className="section-kicker"><Server size={14} /> POR SERVIDOR</span><h2>Reporte mensual individual</h2><p>Selecciona un servidor para generar o volver a cargar su reporte mensual.</p></div>
        {hosts.length > 0 && <label>Servidor<select value={selectedHost} onChange={(event) => setSelectedHost(event.target.value)}>{hosts.map((host) => <option value={host.agent_id} key={host.agent_id}>{host.agent_id}</option>)}</select></label>}
      </div>
      {selectedHost ? <MonthlyReport key={selectedHost} sectionId="host" hostId={selectedHost} title={`Reporte del servidor · ${selectedHost}`} demoMode={demoMode} /> : <div className="panel host-report-empty"><Server size={19} /><strong>No hay servidores registrados</strong><span>Conecta un agente para habilitar los reportes mensuales individuales.</span></div>}
    </section>
    <div className="panel report-note"><div className="report-note-icon"><ShieldAlert size={18} /></div><div><strong>Las métricas muestran la cobertura real, no una conclusión de ausencia de amenazas.</strong><p>La correlación web compara IPs con respuestas HTTP y alertas de red/auth. DNS resume consultas, dominios, tipos de registro y respuestas negativas de dnsmasq. ThreatFox aporta IOCs recientes cruzados localmente con IPs y dominios observados. Las decisiones de CrowdSec describen lo solicitado; el registro del bouncer Nginx aporta evidencia adicional de las denegaciones observadas.</p></div></div>
    <section className="panel report-table-panel"><div className="panel-heading"><div><h2>Principales firmas y escenarios</h2></div></div>{summary.volume_and_severity.top_rules.length === 0 ? <div className="compact-empty"><Siren size={18} /><strong>Sin firmas disponibles</strong><span>No se recibieron eventos con regla o escenario.</span></div> : <div className="rule-list">{summary.volume_and_severity.top_rules.map((rule, index) => <div className="rule-row" key={rule.rule_name}><span className="rule-rank">{String(index + 1).padStart(2, '0')}</span><span>{rule.rule_name}</span><strong>{rule.count.toLocaleString('es-MX')}</strong><div className="rule-bar"><i style={{ width: `${Math.max(4, (rule.count / summary.volume_and_severity.top_rules[0].count) * 100)}%` }} /></div></div>)}</div>}</section>
  </div>;
}
