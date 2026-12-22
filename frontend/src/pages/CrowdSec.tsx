import { AlertTriangle, ChevronDown, ChevronRight, Search, ShieldAlert, X } from 'lucide-react';
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { ActiveDecisions, decisionLabel } from '../components/ActiveDecisions';
import { Remaining } from '../components/Remaining';
import type { SecurityEvent } from '../types';

const PAGE_SIZE = 100;

type Tab = 'decisions' | 'alerts' | 'records';
const tabs: Array<{ id: Tab; label: string }> = [
  { id: 'decisions', label: 'Decisiones activas' },
  { id: 'alerts', label: 'Alertas' },
  { id: 'records', label: 'Todos los registros' },
];

const categories: Array<{ id: string; label: string; eventTypes?: string[] }> = [
  { id: 'all', label: 'Todos los registros' },
  { id: 'alerts', label: 'Alertas y decisiones', eventTypes: ['crowdsec_alert'] },
  { id: 'nginx', label: 'Bloqueos en Nginx', eventTypes: ['nginx_bouncer_block', 'nginx_bouncer_decision'] },
  { id: 'firewall', label: 'Bouncer de firewall', eventTypes: ['firewall_bouncer_activity', 'firewall_bouncer_error'] },
  { id: 'engine', label: 'Motor', eventTypes: ['crowdsec_engine_error', 'crowdsec_engine_log'] },
  { id: 'files', label: 'Archivos y configuración', eventTypes: ['crowdsec_config_snapshot'] },
];

const typeLabels: Record<string, string> = {
  crowdsec_alert: 'Alerta', nginx_bouncer_block: 'Bloqueo Nginx', nginx_bouncer_decision: 'Decisión en Nginx',
  firewall_bouncer_activity: 'Firewall', firewall_bouncer_error: 'Error de firewall',
  crowdsec_engine_error: 'Error del motor', crowdsec_engine_log: 'Motor', crowdsec_config_snapshot: 'Archivos',
};

const fieldLabels: Record<string, string> = {
  message: 'Mensaje', scenario: 'Escenario', country: 'País', as_name: 'Red (ASN)', as_number: 'Número ASN', source_range: 'Rango',
  events_count: 'Eventos detectados', decision_type: 'Decisión', decision_duration: 'Duración', decision_created_at: 'Creada',
  decision_expires_at: 'Vence', decision_target: 'Objetivo', decision_scope: 'Alcance', decision_origin: 'Origen de la decisión',
  decision_count: 'Decisiones', action: 'Acción', service: 'Servicio', level: 'Nivel', path: 'Ruta', entry_count: 'Elementos',
  total_size_bytes: 'Tamaño (bytes)', type: 'Tipo', file: 'Archivo', source: 'Fuente', stage: 'Etapa',
};
const hiddenFields = new Set(['entries', 'content_collected', 'truncated']);

const dateFormat = new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'medium' });

function formatTime(value: string | null) {
  const date = new Date(value ?? '');
  return Number.isNaN(date.valueOf()) ? '—' : dateFormat.format(date);
}

function formatField(key: string, value: unknown) {
  if (key.endsWith('_at')) return formatTime(String(value));
  if (typeof value === 'number') return value.toLocaleString('es-MX');
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

export function CrowdSec({ hostId, refreshSignal }: { hostId: string; refreshSignal: unknown }) {
  const [tab, setTab] = useState<Tab>('decisions');
  const [activeTotal, setActiveTotal] = useState<number | null>(null);

  return <div className="page-stack">
    <section className="welcome-row"><div><h1>CrowdSec</h1><p>Bloqueos vigentes, alertas y registros individuales de CrowdSec.</p></div><div className="range-chip"><ShieldAlert size={15} /><span>{activeTotal === null ? 'Consultando decisiones' : `${activeTotal.toLocaleString('es-MX')} ${activeTotal === 1 ? 'decisión activa' : 'decisiones activas'}`}</span></div></section>
    <section className="panel events-panel">
      <div className="crowdsec-tabs" role="group" aria-label="Vista de CrowdSec">{tabs.map((item) => <button key={item.id} aria-pressed={tab === item.id} onClick={() => setTab(item.id)}>{item.label}</button>)}</div>
      <div hidden={tab !== 'decisions'}><ActiveDecisions hostId={hostId} refreshSignal={refreshSignal} onTotal={setActiveTotal} /></div>
      {tab !== 'decisions' && <Records key={tab} hostId={hostId} refreshSignal={refreshSignal} onlyAlerts={tab === 'alerts'} />}
    </section>
  </div>;
}

function Records({ hostId, refreshSignal, onlyAlerts }: { hostId: string; refreshSignal: unknown; onlyAlerts: boolean }) {
  const [category, setCategory] = useState(onlyAlerts ? 'alerts' : 'all');
  const [query, setQuery] = useState('');
  const [records, setRecords] = useState<SecurityEvent[] | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const [error, setError] = useState('');
  const scope = `${hostId}|${category}`;
  const currentScope = useRef(scope);
  currentScope.current = scope;

  const fetchPage = useCallback((before?: number, signal?: AbortSignal) => api.crowdsecEvents({
    limit: PAGE_SIZE, before, hostId: hostId || undefined, eventTypes: categories.find((item) => item.id === category)?.eventTypes,
  }, signal), [category, hostId]);

  useEffect(() => { setRecords(null); setOpenId(null); setHasMore(false); setError(''); }, [scope]);

  // Se actualiza junto con el resto del dashboard; conserva las páginas ya cargadas.
  useEffect(() => {
    const controller = new AbortController();
    fetchPage(undefined, controller.signal).then(({ events }) => {
      if (controller.signal.aborted) return;
      setRecords((previous) => {
        const oldest = events[events.length - 1]?.ingest_id;
        const older = previous?.filter((item) => item.ingest_id < oldest) ?? [];
        const overlaps = previous?.some((item) => item.ingest_id >= oldest) ?? false;
        if (overlaps && older.length) return [...events, ...older];
        setHasMore(events.length === PAGE_SIZE);
        return events;
      });
      setError('');
    }).catch((cause: unknown) => {
      if (controller.signal.aborted) return;
      setError(cause instanceof Error ? cause.message : 'No se pudieron cargar los registros.');
    });
    return () => controller.abort();
  }, [fetchPage, refreshSignal]);

  const loadMore = async () => {
    const last = records?.[records.length - 1];
    if (!last) return;
    const requestedScope = scope;
    setLoadingMore(true);
    try {
      const { events } = await fetchPage(last.ingest_id);
      if (currentScope.current !== requestedScope) return;
      setRecords((previous) => {
        const known = new Set(previous?.map((item) => item.ingest_id));
        return [...(previous ?? []), ...events.filter((item) => !known.has(item.ingest_id))];
      });
      setHasMore(events.length === PAGE_SIZE);
    } catch (cause) {
      if (currentScope.current === requestedScope) setError(cause instanceof Error ? cause.message : 'No se pudieron cargar más registros.');
    } finally {
      setLoadingMore(false);
    }
  };

  const filtered = useMemo(() => {
    const text = query.trim().toLocaleLowerCase();
    return (records ?? []).filter(({ payload }) => !text || [payload.rule_name, payload.src_ip, payload.host.hostname, payload.attributes.message,
      payload.attributes.scenario, payload.attributes.country, payload.attributes.as_name, payload.attributes.decision_target].join(' ').toLocaleLowerCase().includes(text));
  }, [query, records]);

  return <>
      <div className="filter-bar">
        <label className="search-field"><Search size={16} /><span className="sr-only">Buscar en los registros cargados</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Buscar IP, escenario, país o mensaje" /></label>
        {!onlyAlerts && <label className="filter-select-label"><span>Tipo de registro</span><select value={category} onChange={(event) => setCategory(event.target.value)}>{categories.map((item) => <option value={item.id} key={item.id}>{item.label}</option>)}</select></label>}
        {query && <button className="clear-filters" onClick={() => setQuery('')}><X size={14} />Limpiar</button>}
      </div>
      {error && <div className="whitelist-message whitelist-message--error" role="alert"><AlertTriangle size={15} /><span>{error}</span></div>}
      {records === null ? <div className="empty-table" role="status"><span>{error ? 'Los registros no están disponibles.' : 'Cargando registros…'}</span></div>
        : filtered.length === 0 ? <div className="empty-table" role="status"><Search size={20} /><strong>{records.length ? 'No hay resultados' : 'No hay registros de CrowdSec'}</strong><span>{records.length ? 'Prueba con otra búsqueda o carga más registros.' : 'No hay registros guardados para este host y tipo.'}</span></div>
          : <div className="table-scroll"><table><thead><tr><th><span className="sr-only">Detalle</span></th><th>TIPO</th><th>ESCENARIO / REGISTRO</th><th>IP</th><th>DECISIÓN</th><th>HOST</th><th>FECHA</th></tr></thead><tbody>
            {filtered.map(({ event_id, observed_at, payload }) => {
              const open = openId === event_id;
              const { decision_type: decision, decision_expires_at: expiresAt, action } = payload.attributes;
              const fields = Object.entries(payload.attributes).filter(([key, value]) => value !== null && value !== '' && !hiddenFields.has(key));
              return <Fragment key={event_id}>
                <tr className="crowdsec-row" onClick={() => setOpenId(open ? null : event_id)}>
                  <td><button className="icon-button" aria-expanded={open} aria-label={open ? 'Ocultar detalle' : 'Ver detalle'} onClick={(event) => { event.stopPropagation(); setOpenId(open ? null : event_id); }}>{open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}</button></td>
                  <td><span className={`event-type event-type--${/alert|block|error/.test(payload.event_type) ? 'alert' : 'traffic'}`}><i />{typeLabels[payload.event_type] ?? payload.event_type}</span></td>
                  <td className="rule-cell">{payload.rule_name || 'Registro sin nombre'}</td>
                  <td className="mono-cell">{payload.src_ip || '—'}</td>
                  <td className="remaining-cell">{decision ? <>{decisionLabel(String(decision))}{expiresAt ? <> · <Remaining expiresAt={String(expiresAt)} /></> : null}</> : action ? String(action) : '—'}</td>
                  <td>{payload.host.hostname}</td>
                  <td>{formatTime(observed_at)}</td>
                </tr>
                {open && <tr className="crowdsec-detail"><td colSpan={7}>{fields.length === 0 ? <span className="muted-value">Este registro no tiene más datos.</span> : <dl>{fields.map(([key, value]) => <div key={key} className={key === 'message' ? 'crowdsec-detail-wide' : undefined}><dt>{fieldLabels[key] ?? key}</dt><dd>{formatField(key, value)}</dd></div>)}</dl>}</td></tr>}
              </Fragment>;
            })}
          </tbody></table></div>}
      {hasMore && <div className="crowdsec-more"><button className="button-secondary" disabled={loadingMore} onClick={() => void loadMore()}>{loadingMore ? 'Cargando…' : 'Cargar más registros'}</button></div>}
      <div className="panel-footnote"><span>{filtered.length} de {records?.length ?? 0} registros cargados</span></div>
  </>;
}
