import { useCallback, useEffect, useState } from 'react';
import { Menu, RefreshCw, Shield, Wifi, WifiOff } from 'lucide-react';
import { api } from './api';
import { Sidebar } from './components/Sidebar';
import { Events } from './pages/Events';
import { Hosts } from './pages/Hosts';
import { Overview } from './pages/Overview';
import { Reports } from './pages/Reports';
import { Information } from './pages/Information';
import { SourceDetail } from './pages/SourceDetail';
import { plannedSourcesById } from './data/sources';
import { demoAgents, demoEvents, withDemoSummary } from './data/demo';
import type { AgentHealth, Page, ReportSummary, SecurityEvent } from './types';

const pageTitles: Record<Page, string> = {
  overview: 'Resumen', events: 'Eventos', hosts: 'Hosts y sensores', reports: 'Reportes', information: 'Información importante',
  authentication: 'Autenticación y sistema', web: 'Proxy web', telemetry: 'Telemetría de hosts',
  firewall: 'Firewall y bouncers', dns: 'DNS', threat_intel: 'Inteligencia de amenazas',
};

function LoadingState() {
  return <div className="loading-page" aria-busy="true" aria-label="Cargando datos de seguridad"><div className="loading-mark"><Shield size={23} /></div><div className="skeleton-line skeleton-line--wide" /><div className="skeleton-grid"><i /><i /><i /><i /></div><div className="skeleton-panel" /></div>;
}

export default function App() {
  const demoMode = new URLSearchParams(window.location.search).get('demo') === '1';
  const [page, setPage] = useState<Page>('overview');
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

  const refresh = useCallback(async (signal?: AbortSignal) => {
    setRefreshing(true);
    try {
      const [health, agentData, eventData, authEventData, webEventData, firewallEventData, dnsEventData, reportData] = await Promise.all([api.health(signal), api.agents(signal), api.events(signal), api.events(signal, ['auth', 'system']), api.events(signal, ['web']), api.events(signal, ['firewall']), api.events(signal, ['dns']), api.summary(signal)]);
      setHubOnline(health.status === 'ok');
      setAgents(demoMode ? demoAgents : agentData.agents);
      setEvents(demoMode ? demoEvents : eventData.events);
      setAuthEvents(demoMode ? demoEvents.filter((event) => event.payload.source.kind === 'auth') : authEventData.events);
      setWebEvents(demoMode ? demoEvents.filter((event) => event.payload.source.kind === 'web') : webEventData.events);
      setFirewallEvents(demoMode ? demoEvents.filter((event) => event.payload.source.kind === 'crowdsec') : firewallEventData.events);
      setDnsEvents(demoMode ? demoEvents.filter((event) => event.payload.source.kind === 'dns') : dnsEventData.events);
      setSummary(demoMode ? withDemoSummary(reportData) : reportData);
      setSummaryQueriedAt(new Date());
      setError('');
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === 'AbortError') return;
      setHubOnline(false);
      setError(cause instanceof Error ? cause.message : 'No se pudieron cargar los datos del hub.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    const interval = window.setInterval(() => void refresh(), 30_000);
    return () => { controller.abort(); window.clearInterval(interval); };
  }, [refresh]);

  const content = summary
    ? page === 'overview'
      ? <Overview summary={summary} agents={agents} events={events} criticalEvents={summary.recent_critical_events} summaryQueriedAt={summaryQueriedAt} />
      : page === 'events'
        ? <Events events={events} />
        : page === 'hosts'
          ? <Hosts agents={agents} />
          : page === 'reports'
        ? <Reports summary={summary} demoMode={demoMode} />
            : page === 'information'
              ? <Information onNavigate={setPage} />
              : <SourceDetail source={plannedSourcesById[page]} agents={agents} events={page === 'authentication' ? authEvents : page === 'web' ? webEvents : page === 'firewall' ? firewallEvents : page === 'dns' ? dnsEvents : []} summary={summary} demoMode={demoMode} />
    : null;

  return <div className="app-shell">
    <Sidebar page={page} onNavigate={setPage} open={menuOpen} onClose={() => setMenuOpen(false)} />
    <main className="main-shell">
      <header className="topbar"><div className="topbar-left"><button className="icon-button menu-button" aria-label="Abrir menú" onClick={() => setMenuOpen(true)}><Menu size={19} /></button><div className="breadcrumb"><span>YANKUILOTL</span><b>/</b><strong>{pageTitles[page]}</strong></div></div><div className="topbar-actions"><span className={`connection-state ${hubOnline ? 'connection-state--online' : ''}`} role="status"><i />{hubOnline ? 'Hub conectado' : 'Hub sin conexión'}</span><button className="refresh-button" onClick={() => void refresh()} disabled={refreshing} aria-label="Actualizar datos"><RefreshCw size={15} className={refreshing ? 'spin' : ''} /><span>{refreshing ? 'Actualizando' : 'Actualizar'}</span></button></div></header>
      {error && <div className="global-error" role="alert"><WifiOff size={16} /><span>{error} · Los datos visibles pueden estar desactualizados.</span><button onClick={() => void refresh()} className="text-button">Reintentar</button></div>}
      {demoMode && <div className="demo-banner" role="status"><span className="demo-banner-dot" /><strong>VISTA DE DEMOSTRACIÓN</strong><span>Datos ficticios para mostrar la interfaz. No se guardan en el hub.</span></div>}
      <div className="content-shell">
        {loading ? <LoadingState /> : content ?? <div className="panel fatal-state"><Wifi size={22} /><strong>No se pudieron cargar los datos</strong><span>{error || 'El hub aún no está disponible.'}</span><button className="button-primary" onClick={() => void refresh()}>Reintentar conexión</button></div>}
        <footer className="app-footer"><div className="footer-brand"><strong>YANKUILOTL SOC</strong><span>Datos servidos por el hub central</span></div><div className="footer-meta"><span className="footer-version">v1.0.1</span><span className="footer-credit"><span>Hecho por</span><strong>Marco de la Rosa</strong></span></div></footer>
      </div>
    </main>
  </div>;
}
