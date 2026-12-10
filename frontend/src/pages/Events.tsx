import { Search, SlidersHorizontal, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { SecurityEvent } from '../types';

function label(value: string) {
  return value.replaceAll('_', ' ').replace(/^\w/, (letter) => letter.toLocaleUpperCase('es-MX'));
}

function formatTime(value: string | null) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? '—' : new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

export function Events({ events }: { events: SecurityEvent[] }) {
  const [query, setQuery] = useState('');
  const [type, setType] = useState('all');
  const [source, setSource] = useState('all');
  const filtered = useMemo(() => events.filter(({ payload }) => {
    const matchesType = type === 'all' || payload.event_type === type;
    const matchesSource = source === 'all' || payload.source.product === source;
    const haystack = [payload.rule_name, payload.src_ip, payload.dest_ip, payload.host.hostname, payload.source.product].join(' ').toLocaleLowerCase();
    return matchesType && matchesSource && haystack.includes(query.trim().toLocaleLowerCase());
  }), [events, query, source, type]);
  const eventTypes = [...new Set(events.map((event) => event.payload.event_type))].sort();
  const sources = [...new Set(events.map((event) => event.payload.source.product))].sort();
  const hasFilters = Boolean(query || type !== 'all' || source !== 'all');
  const clearFilters = () => { setQuery(''); setType('all'); setSource('all'); };

  return <div className="page-stack">
    <section className="welcome-row"><div><h1>Eventos</h1><p>Busca y filtra los últimos registros recibidos por el hub.</p></div><div className="range-chip"><SlidersHorizontal size={15} /><span>{filtered.length} de {events.length} eventos</span></div></section>
    <section className="panel events-panel">
      <div className="filter-bar">
        <label className="search-field"><Search size={16} /><span className="sr-only">Buscar por IP, host, regla o fuente</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Buscar IP, host, regla o fuente" /></label>
        <label className="filter-select-label"><span>Fuente</span><select value={source} onChange={(event) => setSource(event.target.value)}><option value="all">Todas las fuentes</option>{sources.map((item) => <option value={item} key={item}>{label(item)}</option>)}</select></label>
        <label className="filter-select-label"><span>Tipo de evento</span><select value={type} onChange={(event) => setType(event.target.value)}><option value="all">Todos los tipos</option>{eventTypes.map((eventType) => <option value={eventType} key={eventType}>{label(eventType)}</option>)}</select></label>
        {hasFilters && <button className="clear-filters" onClick={clearFilters}><X size={14} />Limpiar</button>}
      </div>
      {filtered.length === 0 ? <div className="empty-table" role="status"><Search size={20} /><strong>{events.length === 0 ? 'El hub aún no tiene eventos' : 'No hay resultados'}</strong><span>{events.length === 0 ? 'Revisa que haya un agente conectado y que sus fuentes estén operativas.' : 'Prueba con otra búsqueda o limpia los filtros.'}</span>{hasFilters && <button className="button-secondary" onClick={clearFilters}>Limpiar filtros</button>}</div> : <div className="table-scroll"><table><thead><tr><th>TIPO</th><th>EVENTO / REGLA</th><th>HOST</th><th>IP ORIGEN</th><th>DESTINO</th><th>FECHA</th><th>SEVERIDAD</th></tr></thead><tbody>
        {filtered.map(({ event_id, observed_at, payload }) => <tr key={event_id}><td><span className={`event-type event-type--${payload.event_type.includes('alert') ? 'alert' : 'traffic'}`}><i />{label(payload.event_type)}</span></td><td className="rule-cell">{payload.rule_name || 'Evento sin regla'}<small>{label(payload.source.product)}</small></td><td>{payload.host.hostname}</td><td className="mono-cell">{payload.src_ip || '—'}</td><td className="mono-cell">{payload.dest_ip ? `${payload.dest_ip}${payload.dest_port ? `:${payload.dest_port}` : ''}` : '—'}</td><td>{formatTime(observed_at)}</td><td>{payload.severity === null ? '—' : <span className={`severity-badge severity-${payload.severity}`}>P{payload.severity}</span>}</td></tr>)}
      </tbody></table></div>}
      <div className="panel-footnote"><span>{events.length ? `Mostrando hasta los ${events.length} registros más recientes cargados.` : 'Todavía no hay registros cargados.'}</span><strong>La búsqueda filtra esta página</strong></div>
    </section>
  </div>;
}
