import { Activity, AlertTriangle, CheckCircle2, Clock3, Database, Server } from 'lucide-react';
import type { AgentHealth } from '../types';

function timeAgo(value: string | null) {
  if (!value) return 'Sin reportes';
  const elapsed = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000));
  if (elapsed < 60) return `hace ${elapsed} s`;
  if (elapsed < 3600) return `hace ${Math.floor(elapsed / 60)} min`;
  return `hace ${Math.floor(elapsed / 3600)} h`;
}

export function Hosts({ agents }: { agents: AgentHealth[] }) {
  return <div className="page-stack">
    <section className="welcome-row"><div><div className="eyebrow"><span className="eyebrow-line" /> INVENTARIO Y SALUD</div><h1>Hosts y sensores</h1><p>Estado de conexión, colas locales y fuentes configuradas por agente.</p></div><div className="range-chip"><Server size={15} /><span>{agents.length} agentes registrados</span></div></section>
    {agents.length === 0 ? <section className="panel empty-table" role="status"><Server size={22} /><strong>No hay agentes registrados</strong><span>Define agentes en el archivo de configuración del hub y reinícialo.</span></section> : <section className="host-grid">
      {agents.map((agent) => <article className="panel host-card" key={agent.agent_id}>
        <div className="host-card-top"><span className="host-icon"><Server size={18} /></span><span className={`status-pill status-pill--${agent.status}`}><i />{agent.status === 'healthy' ? 'Operativo' : agent.status === 'degraded' ? 'Degradado' : agent.status === 'offline' ? 'Sin conexión' : 'Desconocido'}</span></div>
        <h2>{agent.agent_id}</h2><div className="host-meta"><Clock3 size={14} />Último contacto {timeAgo(agent.last_seen_at)}</div>
        <div className="host-stats"><div><Database size={14} /><span>Cola local</span><strong>{(agent.health.queue_depth ?? 0).toLocaleString('es-MX')}</strong></div><div><Activity size={14} /><span>Eventos descartados</span><strong className={(agent.health.dropped_events ?? 0) > 0 ? 'warning-text' : ''}>{(agent.health.dropped_events ?? 0).toLocaleString('es-MX')}</strong></div></div>
        {agent.last_error && <div className="host-error"><AlertTriangle size={15} /><span>{agent.last_error}</span></div>}
        <div className="host-source-heading">FUENTES LOCALES <span>{agent.health.sources?.length ?? 0}</span></div>
        {(agent.health.sources ?? []).length === 0 ? <div className="no-sources"><span>No se recibió el estado de sensores.</span></div> : <div className="host-sources">{agent.health.sources?.map((source) => <div className="host-source" key={source.source_id}><span className="source-name"><i className={source.status === 'healthy' ? 'source-dot' : 'source-dot source-dot--warn'} />{source.source_id}</span><span className="source-events">{source.events_parsed.toLocaleString('es-MX')} eventos</span>{source.parse_errors > 0 && <span className="source-errors">{source.parse_errors} errores</span>}{source.message && <span className="source-message">{source.message}</span>}</div>)}</div>}
        <div className="host-card-foot"><CheckCircle2 size={14} /> Cursor confirmado <strong>{agent.cursor.toLocaleString('es-MX')}</strong></div>
      </article>)}
    </section>}
  </div>;
}
