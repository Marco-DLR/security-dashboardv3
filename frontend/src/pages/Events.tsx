import { Search, SlidersHorizontal } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { SecurityEvent } from '../types';

export function Events({ events }: { events: SecurityEvent[] }) {
  const [query, setQuery] = useState('');
  const [type, setType] = useState('all');
  const filtered = useMemo(() => events.filter(({ payload }) => {
    const matchesType = type === 'all' || payload.event_type === type;
    const haystack = [payload.rule_name, payload.src_ip, payload.host.hostname, payload.source.product].join(' ').toLocaleLowerCase();
    return matchesType && haystack.includes(query.toLocaleLowerCase());
  }), [events, query, type]);
  const eventTypes = [...new Set(events.map((event) => event.payload.event_type))];

  return <div className="page-stack">
    <section className="welcome-row"><div><div className="eyebrow"><span className="eyebrow-line" /> INVESTIGACIÓN</div><h1>Eventos de seguridad</h1><p>Explora los eventos normalizados que llegaron al hub central.</p></div><div className="range-chip"><SlidersHorizontal size={15} /><span>{filtered.length} de {events.length} eventos</span></div></section>
    <section className="panel events-panel">
      <div className="filter-bar">
        <label className="search-field"><Search size={16} /><span className="sr-only">Buscar eventos</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Buscar IP, host o regla" /></label>
        <label className="filter-select-label"><span>Tipo de evento</span><select value={type} onChange={(event) => setType(event.target.value)}><option value="all">Todos los tipos</option>{eventTypes.map((eventType) => <option value={eventType} key={eventType}>{eventType.replaceAll('_', ' ')}</option>)}</select></label>
      </div>
      {filtered.length === 0 ? <div className="empty-table" role="status"><Search size={20} /><strong>No hay eventos para mostrar</strong><span>Prueba con otro texto o revisa que el hub haya recibido eventos.</span></div> : <div className="table-scroll"><table><thead><tr><th>TIPO</th><th>EVENTO / REGLA</th><th>HOST</th><th>IP ORIGEN</th><th>DESTINO</th><th>FECHA</th><th>SEVERIDAD</th></tr></thead><tbody>
        {filtered.map(({ event_id, observed_at, payload }) => <tr key={event_id}><td><span className={`event-type event-type--${payload.event_type.includes('alert') ? 'alert' : 'traffic'}`}><i />{payload.event_type.replaceAll('_', ' ')}</span></td><td className="rule-cell">{payload.rule_name || 'Evento sin regla'}<small>{payload.source.product}</small></td><td>{payload.host.hostname}</td><td className="mono-cell">{payload.src_ip || '—'}</td><td className="mono-cell">{payload.dest_ip ? `${payload.dest_ip}${payload.dest_port ? `:${payload.dest_port}` : ''}` : '—'}</td><td>{observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(observed_at)) : '—'}</td><td>{payload.severity === null ? '—' : <span className={`severity-badge severity-${payload.severity}`}>P{payload.severity}</span>}</td></tr>)}
      </tbody></table></div>}
      <div className="panel-footnote"><span>Vista inicial limitada a los últimos 100 eventos recibidos por la API.</span><strong>Ordenados por llegada al hub</strong></div>
    </section>
  </div>;
}
