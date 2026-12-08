import { Activity, ArrowRight, CircleCheck, ShieldAlert, ShieldCheck, Siren } from 'lucide-react';
import type { ReportSummary } from '../types';

export function Reports({ summary }: { summary: ReportSummary }) {
  const blocks = [
    { title: 'Volumen y severidad', icon: Siren, description: `${summary.volume_and_severity.events.toLocaleString('es-MX')} eventos de ${summary.volume_and_severity.hosts} hosts.`, state: 'Disponible' },
    { title: 'Efectividad y respuesta', icon: ShieldCheck, description: summary.effectiveness_and_response.note, state: 'Pendiente de bouncers' },
    { title: 'Impacto y correlación', icon: ShieldAlert, description: `${summary.impact_and_correlation.shared_suricata_crowdsec_ips} IPs compartidas entre Suricata y CrowdSec.`, state: 'Parcial' },
    { title: 'Salud de sensores', icon: Activity, description: `${summary.sensor_health.agents.length} agentes reportan estado al hub.`, state: 'Disponible' },
  ];
  return <div className="page-stack">
    <section className="welcome-row"><div><div className="eyebrow"><span className="eyebrow-line" /> ANÁLISIS Y REPORTES</div><h1>Calidad del reporte</h1><p>Hallazgos con contexto, efectividad y cobertura de los datos recibidos.</p></div><div className="range-chip"><CircleCheck size={15} /><span>Estado basado en datos disponibles</span></div></section>
    <section className="report-block-grid">{blocks.map(({ title, icon: Icon, description, state }, index) => <article className="panel report-block" key={title}><div className="report-number">0{index + 1}</div><span className="report-icon"><Icon size={19} /></span><h2>{title}</h2><p>{description}</p><div className="report-state"><span className={state === 'Disponible' ? 'state-check' : 'state-pending'} />{state}<ArrowRight size={15} /></div></article>)}</section>
    <div className="panel report-note"><div className="report-note-icon"><ShieldAlert size={18} /></div><div><strong>Las métricas muestran la cobertura real, no una conclusión de ausencia de amenazas.</strong><p>La tasa de bloqueo y las correlaciones de autenticación requieren que se conecten bouncers y fuentes de auth/syslog. El hub marcará esos bloques como pendientes hasta recibir esos datos.</p></div></div>
    <section className="panel report-table-panel"><div className="panel-heading"><div><div className="section-kicker">REGLAS MÁS FRECUENTES</div><h2>Principales firmas y escenarios</h2></div></div>{summary.volume_and_severity.top_rules.length === 0 ? <div className="compact-empty"><Siren size={18} /><strong>Sin firmas disponibles</strong><span>No se recibieron eventos con regla o escenario.</span></div> : <div className="rule-list">{summary.volume_and_severity.top_rules.map((rule, index) => <div className="rule-row" key={rule.rule_name}><span className="rule-rank">{String(index + 1).padStart(2, '0')}</span><span>{rule.rule_name}</span><strong>{rule.count.toLocaleString('es-MX')}</strong><div className="rule-bar"><i style={{ width: `${Math.max(4, (rule.count / summary.volume_and_severity.top_rules[0].count) * 100)}%` }} /></div></div>)}</div>}</section>
  </div>;
}
