import { Activity, ArrowDownRight, Bell, CircleAlert, Clock3, Radar, ShieldCheck, Siren, Zap } from 'lucide-react';
import type { AgentHealth, ReportSummary, SecurityEvent } from '../types';
import { MetricCard } from '../components/MetricCard';

function formatTime(value?: string | null) {
  if (!value) return 'Sin actividad registrada';
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Fecha no disponible' : new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

const formatQueryTime = new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' });

function statusLabel(status: string) {
  return status === 'healthy' ? 'Operativo' : status === 'degraded' ? 'Degradado' : status === 'offline' ? 'Sin conexión' : 'Desconocido';
}

export function Overview({ summary, agents, events, criticalEvents, summaryQueriedAt, selectedHostId }: { summary: ReportSummary; agents: AgentHealth[]; events: SecurityEvent[]; criticalEvents: SecurityEvent[]; summaryQueriedAt: Date | null; selectedHostId?: string }) {
  const critical = summary.volume_and_severity.by_severity.filter((item) => item.severity === 1).reduce((sum, item) => sum + item.count, 0);
  const healthy = agents.filter((agent) => agent.status === 'healthy').length;
  const sources = agents.flatMap((agent) => agent.health.sources ?? []);
  const activeSourceCount = sources.filter((source) => source.status === 'healthy').length;
  const latestEvents = events.slice(0, 6);

  return <div className="page-stack">
    <section className="welcome-row">
      <div><h1>Resumen de seguridad</h1><p>{selectedHostId ? `Estado, sensores y eventos de ${selectedHostId}.` : 'Estado de tus agentes, sensores y últimos eventos recibidos.'}</p></div>
      <div className="range-chip"><Clock3 size={15} /><span><strong>Historial almacenado</strong><small>{summaryQueriedAt ? `Actualizado ${formatQueryTime.format(summaryQueriedAt)}` : 'Esperando la primera consulta'}</small></span></div>
    </section>

    <section className="metric-grid" aria-label="Indicadores principales">
      <MetricCard label="Eventos recolectados" value={summary.volume_and_severity.events.toLocaleString('es-MX')} detail="Total almacenado en el hub" tone="mint" icon={<Activity size={18} />} />
      <MetricCard label="Alertas de seguridad" value={summary.volume_and_severity.security_alerts.toLocaleString('es-MX')} detail="Red, autenticación y servicios · histórico" tone="amber" icon={<Siren size={18} />} />
      <MetricCard label="Severidad crítica" value={critical.toLocaleString('es-MX')} detail="Todo el historial · prioridad 1" tone="rose" icon={<CircleAlert size={18} />} />
      <MetricCard label="Agentes operativos" value={`${healthy} / ${agents.length}`} detail={agents.length ? `${activeSourceCount} ${activeSourceCount === 1 ? 'fuente saludable' : 'fuentes saludables'}` : 'Aún no hay agentes conectados'} tone="blue" icon={<ShieldCheck size={18} />} />
    </section>

    <section className="panel critical-events-panel" aria-labelledby="critical-events-title">
      <div className="panel-heading"><div><h2 id="critical-events-title">Alertas críticas</h2><p className="panel-subtitle">Prioridad 1 · más recientes</p></div><span className="critical-event-count">{criticalEvents.length} en vista</span></div>
      {criticalEvents.length === 0 ? <div className="critical-events-empty" role="status"><CircleAlert size={18} /><span>{agents.length === 0 ? 'Aún no hay agentes conectados; no se puede evaluar si existen alertas críticas.' : 'No hay eventos P1 registrados en el historial almacenado.'}</span></div> : <ol className="critical-event-list">
        {criticalEvents.map(({ event_id, observed_at, payload }) => <li key={event_id}>
          <div className="critical-event-mark"><CircleAlert size={16} /></div>
          <div className="critical-event-copy"><strong>{payload.rule_name || 'Evento sin regla'}</strong><span>{payload.host.hostname}{payload.src_ip ? ` · ${payload.src_ip}` : ''}</span></div>
          <time className="critical-event-time">{formatTime(observed_at)}</time>
          <span className="severity-badge severity-1">P1 · Crítica</span>
        </li>)}
      </ol>}
    </section>

    <section className="dashboard-grid">
      <article className="panel trend-panel">
        <div className="panel-heading"><div><h2>Estado de la recolección</h2><p className="panel-subtitle">Salud reportada por los agentes</p></div><span className="live-tag"><span /> ACTUAL</span></div>
        <div className="trend-summary"><strong>{agents.length ? `${healthy} de ${agents.length}` : '0'}</strong><span>agentes operativos</span><span className="trend-note"><Zap size={14} /> Consulta automática activa</span></div>
        <div className="chart-wrap">
          <div className="chart-y-labels"><span>100%</span><span>75%</span><span>50%</span><span>25%</span><span>0%</span></div>
          <div className="chart-area" role="img" aria-label="La gráfica histórica se habilitará cuando el hub acumule series temporales de salud">
            <div className="chart-gridlines"><i /><i /><i /><i /><i /></div>
            <div className="chart-empty"><Activity size={19} /><span>La tendencia aparecerá cuando haya historial de salud</span></div>
          </div>
        </div>
        <div className="chart-legend"><span><i className="legend-dot legend-dot--mint" /> Agentes saludables</span><span><i className="legend-dot legend-dot--amber" /> Fuentes degradadas</span><span className="chart-period">Serie temporal pendiente</span></div>
      </article>

      <article className="panel sources-panel">
        <div className="panel-heading"><div><h2>Salud de los sensores</h2><p className="panel-subtitle">{activeSourceCount} activas de {sources.length} configuradas</p></div><span className="plain-count">{sources.length} en total</span></div>
        {agents.length === 0 ? <div className="compact-empty" role="status"><RadarEmpty /> <strong>Sin agentes registrados</strong><span>Agrega agentes al archivo de configuración del hub.</span></div> : <div className="sensor-list">
          {agents.flatMap((agent) => (agent.health.sources ?? []).map((source) => <div className="sensor-row" key={`${agent.agent_id}-${source.source_id}`}>
            <div className="sensor-symbol"><Activity size={15} /></div><div className="sensor-copy"><strong>{source.source_id}</strong><span>{agent.agent_id} · {source.events_parsed.toLocaleString('es-MX')} eventos procesados</span></div>
            <div className={`status-pill status-pill--${source.status}`}><i />{statusLabel(source.status)}</div>
          </div>))}
          {agents.every((agent) => !agent.health.sources?.length) && <div className="compact-empty"><Activity size={19} /><strong>Esperando el primer reporte</strong><span>El hub aún no recibe el estado de las fuentes.</span></div>}
        </div>}
        <div className="panel-footnote"><span>Eventos esperando entrega</span><strong>{agents.reduce((sum, agent) => sum + (agent.health.queue_depth ?? 0), 0).toLocaleString('es-MX')}</strong></div>
      </article>
    </section>

    <section className="panel events-panel">
      <div className="panel-heading panel-heading--table"><div><h2>Últimos eventos recibidos</h2><p className="panel-subtitle">Vista previa de la página cargada desde el hub</p></div><span className="plain-count">{events.length} cargados</span></div>
      {latestEvents.length === 0 ? <div className="empty-table" role="status"><Bell size={20} /><strong>Aún no hay eventos</strong><span>Cuando los agentes envíen registros, aparecerán aquí.</span></div> : <div className="table-scroll"><table><thead><tr><th>TIPO</th><th>EVENTO / REGLA</th><th>HOST</th><th>IP ORIGEN</th><th>HORA</th><th>SEVERIDAD</th></tr></thead><tbody>
        {latestEvents.map(({ event_id, observed_at, payload }) => <tr key={event_id}>
          <td><span className={`event-type event-type--${payload.event_type === 'alert' || payload.event_type === 'crowdsec_alert' ? 'alert' : 'traffic'}`}><i />{payload.event_type.replaceAll('_', ' ')}</span></td>
          <td className="rule-cell">{payload.rule_name || 'Evento sin regla'}</td><td>{payload.host.hostname}</td><td className="mono-cell">{payload.src_ip || '—'}</td><td className="time-cell">{formatTime(observed_at)}</td>
          <td>{payload.severity === null ? <span className="muted-value">—</span> : <span className={`severity-badge severity-${payload.severity}`}>P{payload.severity}</span>}</td>
        </tr>)}
      </tbody></table></div>}
    </section>
    <div className="data-note"><ArrowDownRight size={14} /> La vista de eventos contiene hasta 100 registros recientes; los totales de arriba abarcan todo lo almacenado.</div>
  </div>;
}

function RadarEmpty() { return <span className="empty-radar"><Radar size={19} /></span>; }
