import { useCallback, useEffect, useRef, useState } from 'react';
import { Menu, RefreshCw, Shield, Wifi, WifiOff } from 'lucide-react';
import { api, ApiError } from './api';
import { Sidebar } from './components/Sidebar';
import { CrowdSec } from './pages/CrowdSec';
import { Events } from './pages/Events';
import { Hosts } from './pages/Hosts';
import { Overview } from './pages/Overview';
import { Reports } from './pages/Reports';
import { Information } from './pages/Information';
import { Whitelist } from './pages/Whitelist';
import { SourceDetail } from './pages/SourceDetail';
import { plannedSourcesById } from './data/sources';
import { demoAgents, demoEvents, withDemoSummary } from './data/demo';
import type { AgentHealth, Page, ReportSummary, SecurityEvent } from './types';

const pageTitles: Record<Page, string> = {
  overview: 'Resumen', events: 'Eventos', hosts: 'Hosts y sensores', reports: 'Reportes', information: 'Información importante', whitelist: 'Whitelist', crowdsec: 'CrowdSec',
  authentication: 'Autenticación y sistema', web: 'Proxy web', telemetry: 'Telemetría de hosts',
  firewall: 'Firewall y bouncers', dns: 'DNS', threat_intel: 'Inteligencia de amenazas',
};

function LoadingState() {
  return <div className="loading-page" aria-busy="true" aria-label="Cargando datos de seguridad"><div className="loading-mark"><Shield size={23} /></div><div className="skeleton-line skeleton-line--wide" /><div className="skeleton-grid"><i /><i /><i /><i /></div><div className="skeleton-panel" /></div>;
}

export default function App() {
  const demoMode = new URLSearchParams(window.location.search).get('demo') === '1';
  const [page, setPage] = useState<Page>('overview');
  const [allAgents, setAllAgents] = useState<AgentHealth[]>([]);
  const [selectedHostId, setSelectedHostId] = useState('');
  const [agents, setAgents] = useState<AgentHealth[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [authEvents, setAuthEvents] = useState<SecurityEvent[]>([]);
  const [webEvents, setWebEvents] = useState<SecurityEvent[]>([]);
  const [firewallEvents, setFirewallEvents] = useState<SecurityEvent[]>([]);
  const [dnsEvents, setDnsEvents] = useState<SecurityEvent[]>([]);
  const [summary, setSummary] = useState<ReportSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [summaryQueriedAt, setSummaryQueriedAt] = useState<Date | null>(null);
  const [error, setError] = useState('');
  const [hubOnline, setHubOnline] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  const [summaryPending, setSummaryPending] = useState(false);

  const refreshInFlight = useRef(false);
  const latestRefresh = useRef(0);
  const refresh = useCallback(async (signal?: AbortSignal, fromTimer = false) => {
    // El refresco automático no apila consultas: si la anterior sigue en curso (hub lento), se omite este ciclo.
    if (fromTimer && refreshInFlight.current) return;
    refreshInFlight.current = true;
    const refreshId = ++latestRefresh.current;
    setRefreshing(true);
    try {
      const hostId = selectedHostId || undefined;
      const [health, agentData, eventData, authEventData, webEventData, firewallEventData, dnsEventData, reportData] = await Promise.all([api.health(signal), api.agents(signal), api.events(signal, undefined, 100, hostId), api.events(signal, ['auth', 'system'], 100, hostId), api.events(signal, ['web'], 100, hostId), api.events(signal, ['firewall'], 100, hostId), api.events(signal, ['dns'], 100, hostId), api.summary(signal, hostId).catch((cause: unknown) => {
        if (cause instanceof DOMException && cause.name === 'AbortError') throw cause;
        return cause instanceof Error ? cause : new Error('No se pudo cargar el resumen.');
      })]);
      // Si mientras tanto se eligió otro host, esta respuesta ya no corresponde a lo que se muestra.
      if (refreshId !== latestRefresh.current) return;
      setHubOnline(health.status === 'ok');
      const nextAgents = demoMode ? demoAgents : agentData.agents;
      const scopedDemoEvents = selectedHostId ? demoEvents.filter((event) => event.agent_id === selectedHostId) : demoEvents;
      setAllAgents(nextAgents);
      setAgents(selectedHostId ? nextAgents.filter((agent) => agent.agent_id === selectedHostId) : nextAgents);
      setEvents(demoMode ? scopedDemoEvents : eventData.events);
      setAuthEvents(demoMode ? scopedDemoEvents.filter((event) => event.payload.source.kind === 'auth') : authEventData.events);
      setWebEvents(demoMode ? scopedDemoEvents.filter((event) => event.payload.source.kind === 'web') : webEventData.events);
      setFirewallEvents(demoMode ? scopedDemoEvents.filter((event) => event.payload.source.kind === 'crowdsec') : firewallEventData.events);
      setDnsEvents(demoMode ? scopedDemoEvents.filter((event) => event.payload.source.kind === 'dns') : dnsEventData.events);
      // Un fallo del resumen no oculta los eventos. 503 = el hub todavía lo está calculando.
      if (reportData instanceof Error) {
        const pending = reportData instanceof ApiError && reportData.status === 503;
        setSummaryPending(pending);
        setError(pending ? '' : reportData.message);
        return;
      }
      setSummaryPending(false);
      setSummary(demoMode ? withDemoSummary(reportData, selectedHostId || undefined) : reportData);
      // El hub puede entregar el último resumen guardado mientras recalcula: se muestra cuándo se calculó.
      setSummaryQueriedAt(reportData.summary_generated_at ? new Date(reportData.summary_generated_at) : new Date());
      setError('');
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === 'AbortError') return;
      if (refreshId !== latestRefresh.current) return;
      setHubOnline(false);
      setSummaryPending(false);
      setError(cause instanceof Error ? cause.message : 'No se pudieron cargar los datos del hub.');
    } finally {
      if (refreshId === latestRefresh.current) {
        refreshInFlight.current = false;
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [demoMode, selectedHostId]);

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    const interval = window.setInterval(() => void refresh(undefined, true), 30_000);
    return () => { controller.abort(); window.clearInterval(interval); };
  }, [refresh]);

  // Mientras el hub calcula el resumen se consulta más seguido, para mostrarlo en cuanto esté listo.
  useEffect(() => {
    if (!summaryPending) return;
    const interval = window.setInterval(() => void refresh(undefined, true), 5_000);
    return () => window.clearInterval(interval);
  }, [summaryPending, refresh]);

  const selectHost = (hostId: string) => {
    // No dejar en pantalla los datos del host anterior bajo el nombre del nuevo.
    setSelectedHostId(hostId);
    setSummary(null);
    setSummaryPending(false);
    setLoading(true);
  };

  // Eventos y Hosts no dependen del resumen: se muestran en cuanto el hub responde.
  const content = page === 'whitelist' ? <Whitelist /> : page === 'crowdsec' ? <CrowdSec hostId={selectedHostId} refreshSignal={events} /> : summary || (hubOnline && (page === 'events' || page === 'hosts'))
    ? page === 'events'
      ? <Events events={events} />
      : page === 'hosts'
        ? <Hosts agents={agents} />
        : !summary
          ? null
          : page === 'overview'
      ? <Overview summary={summary} agents={agents} events={events} criticalEvents={summary.recent_critical_events} summaryQueriedAt={summaryQueriedAt} selectedHostId={selectedHostId} />
      : page === 'reports'
        ? <Reports summary={summary} demoMode={demoMode} selectedHostId={selectedHostId} />
            : page === 'information'
              ? <Information onNavigate={setPage} />
              : <SourceDetail source={plannedSourcesById[page]} agents={agents} events={page === 'authentication' ? authEvents : page === 'web' ? webEvents : page === 'firewall' ? firewallEvents : page === 'dns' ? dnsEvents : []} summary={summary} demoMode={demoMode} selectedHostId={selectedHostId} />
    : null;

  return <div className="app-shell">
    <Sidebar page={page} onNavigate={setPage} open={menuOpen} onClose={() => setMenuOpen(false)} />
    <main className="main-shell">
      <header className="topbar"><div className="topbar-left"><button className="icon-button menu-button" aria-label="Abrir menú" onClick={() => setMenuOpen(true)}><Menu size={19} /></button><div className="breadcrumb"><span>YANKUILOTL</span><b>/</b><strong>{pageTitles[page]}</strong></div></div><div className="topbar-actions">{page !== 'information' && page !== 'whitelist' && <label className="global-host-filter"><span>Host</span><select aria-label="Filtrar todos los apartados por host" value={selectedHostId} onChange={(event) => selectHost(event.target.value)}><option value="">Todos los hosts</option>{allAgents.map((agent) => <option key={agent.agent_id} value={agent.agent_id}>{agent.agent_id}</option>)}</select></label>}<span className={`connection-state ${hubOnline ? 'connection-state--online' : ''}`} role="status"><i />{hubOnline ? 'Hub conectado' : 'Hub sin conexión'}</span><button className="refresh-button" onClick={() => void refresh()} disabled={refreshing} aria-label="Actualizar datos"><RefreshCw size={15} className={refreshing ? 'spin' : ''} /><span>{refreshing ? 'Actualizando' : 'Actualizar'}</span></button></div></header>
      {error && <div className="global-error" role="alert"><WifiOff size={16} /><span>{error} · Los datos visibles pueden estar desactualizados.</span><button onClick={() => void refresh()} className="text-button">Reintentar</button></div>}
      {demoMode && <div className="demo-banner" role="status"><span className="demo-banner-dot" /><strong>VISTA DE DEMOSTRACIÓN</strong><span>Datos ficticios para mostrar la interfaz. No se guardan en el hub.</span></div>}
      <div className="content-shell">
        {loading && page !== 'whitelist' && page !== 'crowdsec' ? <LoadingState /> : content ?? (summaryPending ? <div className="panel fatal-state" role="status"><RefreshCw size={22} className="spin" /><strong>Calculando el resumen</strong><span>Es la primera vez que se consulta este alcance. Aparecerá aquí en cuanto esté listo; los eventos ya se pueden ver en «Eventos».</span></div> : <div className="panel fatal-state"><Wifi size={22} /><strong>No se pudieron cargar los datos</strong><span>{error || 'El hub aún no está disponible.'}</span><button className="button-primary" onClick={() => void refresh()}>Reintentar conexión</button></div>)}
        <footer className="app-footer"><div className="footer-brand"><strong>YANKUILOTL SOC</strong><span>Datos servidos por el hub central</span></div><div className="footer-meta"><span className="footer-version">v1.0.1</span><span className="footer-credit"><span>Hecho por</span><strong>Marco de la Rosa</strong></span></div></footer>
      </div>
    </main>
  </div>;
}
