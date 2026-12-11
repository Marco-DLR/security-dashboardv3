import { CircleDashed, FileText, ListChecks, Target } from 'lucide-react';
import { useCallback, useState } from 'react';
import { MonthlyReport } from '../components/MonthlyReport';
import { ReportDrawer } from '../components/ReportDrawer';
import type { PlannedSource } from '../data/sources';
import type { AgentHealth, ReportSummary, SecurityEvent } from '../types';

function eventLabel(value: string) {
  return ({ authentication_success: 'Acceso aceptado', authentication_failure: 'Acceso fallido', privilege_escalation: 'Escalación de privilegios', auth_session: 'Sesión de autenticación', auth_activity: 'Actividad de autenticación', service_error: 'Error de servicio', web_request: 'Solicitud HTTP', web_http_error: 'Respuesta HTTP de atención', web_server_error: 'Error web', nginx_bouncer_block: 'Bloqueo observado en Nginx', nginx_bouncer_decision: 'Decisión reportada por Nginx', firewall_bouncer_activity: 'Actividad del bouncer', firewall_bouncer_error: 'Error del bouncer', crowdsec_alert: 'Decisión de CrowdSec', crowdsec_engine_error: 'Error del motor CrowdSec', crowdsec_engine_log: 'Actividad del motor CrowdSec', crowdsec_config_snapshot: 'Cambio de configuración CrowdSec', dns_query: 'Consulta DNS', dns_response: 'Respuesta DNS', dns_error: 'Error DNS' } as Record<string, string>)[value] ?? value.replaceAll('_', ' ');
}

function display(value: unknown) {
  return value === null || value === undefined || value === '' ? '—' : String(value);
}

function eventDetail(value: unknown) {
  const text = display(value);
  return text.length > 220 ? `${text.slice(0, 217)}…` : text;
}

function ThreatIntelOverview({ summary }: { summary: ReportSummary }) {
  const metrics = summary.threat_intel;
  const status = metrics.status === 'healthy' ? 'Actualizado' : metrics.status === 'degraded' ? 'Error de actualización' : 'Requiere configuración';
  const synced = metrics.last_synced_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(metrics.last_synced_at)) : '—';
  return <>
    <section className="panel auth-health-panel" aria-labelledby="threat-feed-title">
      <div className="panel-heading"><div><h2 id="threat-feed-title">Fuente de inteligencia</h2><p className="panel-subtitle">ThreatFox · conjunto reciente de indicadores de IP y dominio</p></div><span className="plain-count">{status}</span></div>
      <div className="integration-status"><span className={`coverage-dot ${metrics.status === 'healthy' ? 'coverage-dot--ready' : ''}`} /><div><strong>{metrics.status === 'healthy' ? `${metrics.provider} sincronizado` : metrics.status === 'degraded' ? 'No se pudo actualizar el feed' : 'Feed aún no configurado'}</strong><p>{metrics.status === 'healthy' ? `Última actualización: ${synced}. Se comparan los eventos locales con indicadores recientes.` : metrics.status === 'degraded' ? `${metrics.last_error ?? 'Error desconocido'}. Se conserva el último conjunto descargado correctamente.` : 'Define YANKUILOTL_THREATFOX_AUTH_KEY en .env para activar la descarga periódica. El hub solo descarga el feed y cruza los datos localmente.'}</p></div></div>
      {metrics.status === 'not_configured' && <div className="compact-empty"><strong>Cómo habilitarlo</strong><span>Obtén una Auth-Key en el portal de abuse.ch y añádela a .env con el nombre YANKUILOTL_THREATFOX_AUTH_KEY. Reinicia el hub para iniciar la sincronización. No se consultan las IPs observadas contra servicios externos.</span></div>}
    </section>
    <section className="metric-grid auth-metric-grid" aria-label="Métricas de inteligencia de amenazas">
      <article className="metric-card"><div className="metric-top"><span className="metric-label">IOCs descargados</span></div><div className="metric-value">{metrics.indicators.toLocaleString('es-MX')}</div><div className="metric-detail">IPs y dominios del feed reciente</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Coincidencias</span></div><div className="metric-value">{metrics.matched_indicators.toLocaleString('es-MX')}</div><div className="metric-detail">Indicadores presentes en eventos locales</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Eventos relacionados</span></div><div className="metric-value">{metrics.matched_events.toLocaleString('es-MX')}</div><div className="metric-detail">Coincidencias por IP o dominio</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Hosts afectados</span></div><div className="metric-value">{metrics.affected_hosts.toLocaleString('es-MX')}</div><div className="metric-detail">Hosts con al menos una coincidencia</div></article>
    </section>
    <section className="web-detail-grid">
      <article className="panel integration-detail"><div className="integration-detail-heading"><ListChecks size={17} /><h2>Países en CrowdSec</h2></div>{metrics.top_countries.length ? <ul>{metrics.top_countries.slice(0, 6).map(({ country, count, ips }) => <li key={country}><strong>{country}</strong> · {ips} IPs · {count} eventos</li>)}</ul> : <p>Se mostrarán cuando los eventos de CrowdSec incluyan país de origen.</p>}</article>
      <article className="panel integration-detail"><div className="integration-detail-heading"><Target size={17} /><h2>Redes ASN en CrowdSec</h2></div>{metrics.top_asns.length ? <ul>{metrics.top_asns.slice(0, 6).map(({ as_number, as_name, count, ips }) => <li key={as_number}><strong>AS{as_number}</strong> · {as_name ?? 'Nombre no reportado'} · {ips} IPs · {count} eventos</li>)}</ul> : <p>Se mostrarán cuando los eventos de CrowdSec incluyan ASN.</p>}</article>
    </section>
    <section className="panel events-panel auth-events-panel">
      <div className="panel-heading"><div><h2>Coincidencias observadas</h2><p className="panel-subtitle">Eventos de Suricata, CrowdSec, DNS, web y otras fuentes locales</p></div><span className="plain-count">{metrics.matches.length} cargadas</span></div>
      {metrics.matches.length === 0 ? <div className="empty-table" role="status"><ListChecks size={20} /><strong>{metrics.status === 'not_configured' ? 'Activa un feed para comenzar' : 'No hay coincidencias CTI'}</strong><span>{metrics.status === 'not_configured' ? 'La sección se actualizará después de configurar la Auth-Key y conectar agentes.' : 'No se encontraron eventos que coincidan con los indicadores descargados. Esto no confirma por sí solo que el entorno esté libre de amenazas.'}</span></div> : <div className="table-scroll"><table><thead><tr><th>INDICADOR</th><th>AMENAZA / MALWARE</th><th>ASN / PAÍS</th><th>HOST</th><th>CONFIANZA</th><th>EVENTOS</th><th>ÚLTIMA OBSERVACIÓN</th></tr></thead><tbody>
        {metrics.matches.map((item) => <tr key={`${item.indicator}-${item.hostname}`}><td className="rule-cell"><code>{item.value}</code><small>{item.indicator_type}</small></td><td>{display(item.malware ?? item.threat_type)}<small>{display(item.threat_type)}{item.reference?.startsWith('https://') ? <> · <a href={item.reference} target="_blank" rel="noreferrer">referencia</a></> : null}</small></td><td>{item.as_number ? `AS${item.as_number}` : '—'}<small>{item.as_name ?? item.country ?? 'Sin contexto de ASN/país en el evento'}</small></td><td>{display(item.hostname)}{item.host_count > 1 ? <small>{item.host_count} hosts</small> : null}</td><td>{item.confidence === null ? '—' : `${item.confidence}%`}</td><td>{item.event_count.toLocaleString('es-MX')}</td><td>{item.last_observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(item.last_observed_at)) : '—'}</td></tr>)}
      </tbody></table></div>}
      <div className="panel-footnote"><span>El feed incluye IOCs publicados por ThreatFox durante los últimos 7 días y se actualiza cada 6 horas.</span><strong>Correlación local · no comparte observables</strong></div>
    </section>
    <section className="panel report-note"><div className="report-note-icon"><Target size={18} /></div><div><strong>Interpreta cada coincidencia con su contexto.</strong><p>Una coincidencia es una referencia para investigar, no una confirmación automática de compromiso. Si CrowdSec ya aporta país y ASN, la tabla los muestra; una fuente GeoIP local ampliará esa cobertura.</p></div></section>
  </>;
}

function AuthenticationOverview({ source, agents, events }: { source: PlannedSource; agents: AgentHealth[]; events: SecurityEvent[] }) {
  const configuredSources = (source.collectorIds ?? []).flatMap((sourceId) => agents.flatMap((agent) =>
    (agent.health.sources ?? []).filter((health) => health.source_id === sourceId).map((health) => ({ ...health, agent_id: agent.agent_id })),
  ));
  const failures = events.filter(({ payload }) => payload.event_type === 'authentication_failure').length;
  const successes = events.filter(({ payload }) => payload.event_type === 'authentication_success').length;
  const escalations = events.filter(({ payload }) => payload.event_type === 'privilege_escalation').length;
  const errors = events.filter(({ payload }) => payload.event_type === 'service_error').length;

  return <>
    <section className="panel auth-health-panel" aria-labelledby="auth-health-title">
      <div className="panel-heading"><div><h2 id="auth-health-title">Estado de los recolectores</h2><p className="panel-subtitle">Lectura incremental de logs locales de autenticación y sistema</p></div><span className="plain-count">{configuredSources.length} archivos reportados</span></div>
      <div className="auth-source-list">{(source.collectorIds ?? []).map((sourceId) => {
        const reports = configuredSources.filter((item) => item.source_id === sourceId);
        return <div className="auth-source-row" key={sourceId}>
          <span className={`coverage-dot ${reports.some((item) => item.status === 'healthy') ? 'coverage-dot--ready' : ''}`} />
          <strong>{sourceId === 'linux-auth' ? '/var/log/auth.log' : '/var/log/syslog'}</strong>
          {reports.length ? <span>{reports.map((item) => `${item.agent_id}: ${item.lines_read.toLocaleString('es-MX')} líneas, ${item.events_parsed.toLocaleString('es-MX')} eventos`).join(' · ')}</span> : <span>Sin configurar en agentes</span>}
          <small>{reports.length ? reports.map((item) => item.status === 'healthy' ? 'Operativo' : item.status === 'unavailable' ? 'Archivo no disponible' : 'Revisar recolector').join(' · ') : 'Pendiente'}</small>
        </div>;
      })}</div>
      {configuredSources.some((item) => item.message) && <p className="auth-health-message">{configuredSources.filter((item) => item.message).map((item) => `${item.source_id}: ${item.message}`).join(' · ')}</p>}
    </section>

    <section className="metric-grid auth-metric-grid" aria-label="Métricas de autenticación y sistema">
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Accesos fallidos</span></div><div className="metric-value">{failures.toLocaleString('es-MX')}</div><div className="metric-detail">En los últimos {events.length.toLocaleString('es-MX')} eventos cargados</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Accesos aceptados</span></div><div className="metric-value">{successes.toLocaleString('es-MX')}</div><div className="metric-detail">En los últimos {events.length.toLocaleString('es-MX')} eventos cargados</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Uso de sudo / su</span></div><div className="metric-value">{escalations.toLocaleString('es-MX')}</div><div className="metric-detail">Escalaciones registradas en la vista</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Errores de servicios</span></div><div className="metric-value">{errors.toLocaleString('es-MX')}</div><div className="metric-detail">Errores encontrados en syslog</div></article>
    </section>

    <section className="panel events-panel auth-events-panel">
      <div className="panel-heading"><div><h2>Actividad reciente</h2><p className="panel-subtitle">Eventos de acceso, privilegios y errores de servicio</p></div><span className="plain-count">{events.length} cargados</span></div>
      {events.length === 0 ? <div className="empty-table" role="status"><ListChecks size={20} /><strong>No hay actividad de autenticación todavía</strong><span>Configura `linux-auth` y `linux-syslog` en el agente para empezar a enviar registros.</span></div> : <div className="table-scroll"><table><thead><tr><th>TIPO</th><th>USUARIO / DETALLE</th><th>HOST</th><th>IP ORIGEN</th><th>FECHA</th></tr></thead><tbody>
        {events.map(({ event_id, observed_at, payload }) => <tr key={event_id}><td>{eventLabel(payload.event_type)}</td><td className="rule-cell">{display(payload.attributes.user)}<small>{eventDetail(payload.attributes.message ?? payload.rule_name)}</small></td><td>{payload.host.hostname}</td><td className="mono-cell">{display(payload.src_ip)}</td><td>{observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(observed_at)) : '—'}</td></tr>)}
      </tbody></table></div>}
      <div className="panel-footnote"><span>Esta vista muestra hasta 100 eventos recientes de autenticación y sistema.</span><strong>Sin comandos remotos</strong></div>
    </section>
  </>;
}

function WebOverview({ source, agents, events, summary }: { source: PlannedSource; agents: AgentHealth[]; events: SecurityEvent[]; summary: ReportSummary }) {
  const configuredSources = (source.collectorIds ?? []).flatMap((sourceId) => agents.flatMap((agent) =>
    (agent.health.sources ?? []).filter((health) => health.source_id === sourceId).map((health) => ({ ...health, agent_id: agent.agent_id })),
  ));
  const metrics = summary.web;

  return <>
    <section className="panel auth-health-panel" aria-labelledby="web-health-title">
      <div className="panel-heading"><div><h2 id="web-health-title">Estado de los recolectores</h2><p className="panel-subtitle">Lectura incremental de logs de acceso y errores web</p></div><span className="plain-count">{configuredSources.length} archivos reportados</span></div>
      <div className="auth-source-list">{(source.collectorIds ?? []).map((sourceId) => {
        const reports = configuredSources.filter((item) => item.source_id === sourceId);
        return <div className="auth-source-row" key={sourceId}>
          <span className={`coverage-dot ${reports.some((item) => item.status === 'healthy') ? 'coverage-dot--ready' : ''}`} />
          <strong>{sourceId === 'web-access' ? 'Log de accesos' : 'Log de errores'}</strong>
          {reports.length ? <span>{reports.map((item) => `${item.agent_id}: ${item.lines_read.toLocaleString('es-MX')} líneas, ${item.events_parsed.toLocaleString('es-MX')} eventos`).join(' · ')}</span> : <span>Sin configurar en agentes</span>}
          <small>{reports.length ? reports.map((item) => item.status === 'healthy' ? 'Operativo' : item.status === 'unavailable' ? 'Archivo no disponible' : 'Revisar recolector').join(' · ') : 'Pendiente'}</small>
        </div>;
      })}</div>
      {configuredSources.some((item) => item.message) && <p className="auth-health-message">{configuredSources.filter((item) => item.message).map((item) => `${item.source_id}: ${item.message}`).join(' · ')}</p>}
    </section>

    <section className="metric-grid auth-metric-grid" aria-label="Métricas de proxy y servidor web">
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Solicitudes HTTP</span></div><div className="metric-value">{metrics.requests.toLocaleString('es-MX')}</div><div className="metric-detail">Total histórico</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Respuestas a revisar</span></div><div className="metric-value">{metrics.http_errors.toLocaleString('es-MX')}</div><div className="metric-detail">401, 403, 5xx y errores del servidor</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">IPs correlacionadas</span></div><div className="metric-value">{metrics.correlated_ips.toLocaleString('es-MX')}</div><div className="metric-detail">Con alertas de red o fallos de auth</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Logs leídos</span></div><div className="metric-value">{configuredSources.reduce((sum, item) => sum + item.lines_read, 0).toLocaleString('es-MX')}</div><div className="metric-detail">Contador reportado por los agentes</div></article>
    </section>

    <section className="web-detail-grid">
      <article className="panel integration-detail"><div className="integration-detail-heading"><ListChecks size={17} /><h2>Códigos HTTP</h2></div>
        {metrics.status_codes.length ? <ul>{metrics.status_codes.map(({ status, count }) => <li key={status}><strong>{status}</strong> · {count.toLocaleString('es-MX')} respuestas</li>)}</ul> : <p>Los códigos aparecerán al recibir logs de acceso.</p>}
      </article>
      <article className="panel integration-detail"><div className="integration-detail-heading"><Target size={17} /><h2>Rutas más solicitadas</h2></div>
        {metrics.top_paths.length ? <ul>{metrics.top_paths.slice(0, 6).map(({ path, count }) => <li key={path}><code>{path}</code> · {count.toLocaleString('es-MX')}</li>)}</ul> : <p>Las rutas aparecerán al recibir logs de acceso.</p>}
      </article>
      <article className="panel integration-detail web-agent-list"><div className="integration-detail-heading"><Target size={17} /><h2>User-agents frecuentes</h2></div>
        {metrics.top_user_agents.length ? <ul>{metrics.top_user_agents.slice(0, 6).map(({ user_agent, count }) => <li key={user_agent}>{eventDetail(user_agent)} · {count.toLocaleString('es-MX')}</li>)}</ul> : <p>Los user-agents aparecerán al recibir logs de acceso.</p>}
      </article>
    </section>

    <section className="panel events-panel auth-events-panel">
      <div className="panel-heading"><div><h2>Solicitudes recientes</h2><p className="panel-subtitle">Accesos y respuestas HTTP más recientes</p></div><span className="plain-count">{events.length} cargados</span></div>
      {events.length === 0 ? <div className="empty-table" role="status"><ListChecks size={20} /><strong>No hay solicitudes web todavía</strong><span>Configura los recolectores web-access y web-error en el agente para empezar a enviar registros.</span></div> : <div className="table-scroll"><table><thead><tr><th>ESTADO</th><th>RUTA / MÉTODO</th><th>HOST</th><th>IP CLIENTE</th><th>USER-AGENT</th><th>FECHA</th></tr></thead><tbody>
        {events.map(({ event_id, observed_at, payload }) => <tr key={event_id}><td>{display(payload.attributes.status ?? eventLabel(payload.event_type))}</td><td className="rule-cell">{display(payload.attributes.method)} <code>{display(payload.attributes.path)}</code><small>{display(payload.source.product)}</small></td><td>{payload.host.hostname}</td><td className="mono-cell">{display(payload.src_ip)}</td><td>{eventDetail(payload.attributes.user_agent)}</td><td>{observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(observed_at)) : '—'}</td></tr>)}
      </tbody></table></div>}
      <div className="panel-footnote"><span>Esta vista muestra hasta 100 eventos web recientes.</span><strong>Las query strings no se almacenan</strong></div>
    </section>
  </>;
}

function DNSOverview({ source, agents, events, summary }: { source: PlannedSource; agents: AgentHealth[]; events: SecurityEvent[]; summary: ReportSummary }) {
  const reports = (source.collectorIds ?? []).flatMap((sourceId) => agents.flatMap((agent) =>
    (agent.health.sources ?? []).filter((health) => health.source_id === sourceId).map((health) => ({ ...health, agent_id: agent.agent_id })),
  ));
  const metrics = summary.dns;
  return <>
    <section className="panel auth-health-panel" aria-labelledby="dns-health-title">
      <div className="panel-heading"><div><h2 id="dns-health-title">Estado del recolector</h2><p className="panel-subtitle">Lectura incremental del log syslog de dnsmasq</p></div><span className="plain-count">{reports.length} fuentes reportadas</span></div>
      <div className="auth-source-list">{reports.length ? reports.map((item) => <div className="auth-source-row" key={`${item.agent_id}-${item.source_id}`}>
        <span className={`coverage-dot ${item.status === 'healthy' ? 'coverage-dot--ready' : ''}`} /><strong>{item.agent_id} · {item.source_id}</strong>
        <span>{item.lines_read.toLocaleString('es-MX')} líneas · {item.events_parsed.toLocaleString('es-MX')} consultas/respuestas · {item.parse_errors.toLocaleString('es-MX')} errores de lectura</span>
        <small>{item.status === 'healthy' ? 'Operativo' : item.status === 'unavailable' ? 'Log no disponible' : 'Revisar recolector'}</small>
      </div>) : <div className="empty-table" role="status"><strong>Sin agentes con DNS configurado</strong><span>Agrega dnsmasq-queries en agent.toml, habilita el registro de consultas en dnsmasq y despliega el agente.</span></div>}</div>
      {reports.some((item) => item.message) && <p className="auth-health-message">{reports.filter((item) => item.message).map((item) => `${item.agent_id}: ${item.message}`).join(' · ')}</p>}
    </section>
    <section className="metric-grid auth-metric-grid" aria-label="Métricas DNS">
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Consultas</span></div><div className="metric-value">{metrics.queries.toLocaleString('es-MX')}</div><div className="metric-detail">Histórico recibido</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Respuestas</span></div><div className="metric-value">{metrics.responses.toLocaleString('es-MX')}</div><div className="metric-detail">Incluye respuestas y caché</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Errores DNS</span></div><div className="metric-value">{metrics.errors.toLocaleString('es-MX')}</div><div className="metric-detail">NXDOMAIN, SERVFAIL, REFUSED y NODATA</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Dominios / clientes</span></div><div className="metric-value">{metrics.domains.toLocaleString('es-MX')} / {metrics.hosts.toLocaleString('es-MX')}</div><div className="metric-detail">Vistos en las consultas históricas</div></article>
    </section>
    <section className="web-detail-grid">
      <article className="panel integration-detail"><div className="integration-detail-heading"><ListChecks size={17} /><h2>Dominios frecuentes</h2></div>{metrics.top_domains.length ? <ul>{metrics.top_domains.slice(0, 6).map(({ domain, count }) => <li key={domain}><code>{domain}</code> · {count.toLocaleString('es-MX')}</li>)}</ul> : <p>Los dominios aparecerán al recibir consultas DNS.</p>}</article>
      <article className="panel integration-detail"><div className="integration-detail-heading"><Target size={17} /><h2>Clientes más activos</h2></div>{metrics.top_hosts.length ? <ul>{metrics.top_hosts.slice(0, 6).map(({ hostname, count }) => <li key={hostname}><strong className="mono-cell">{hostname}</strong> · {count.toLocaleString('es-MX')} consultas</li>)}</ul> : <p>Las IPs cliente aparecerán si dnsmasq las incluye en las consultas.</p>}</article>
      <article className="panel integration-detail"><div className="integration-detail-heading"><Target size={17} /><h2>Tipos consultados</h2></div>{metrics.query_types.length ? <ul>{metrics.query_types.map(({ query_type, count }) => <li key={query_type}><strong>{query_type}</strong> · {count.toLocaleString('es-MX')}</li>)}</ul> : <p>Los tipos A, AAAA, MX y otros aparecerán al recibir consultas.</p>}</article>
    </section>
    <section className="panel events-panel auth-events-panel">
      <div className="panel-heading"><div><h2>Actividad DNS reciente</h2><p className="panel-subtitle">Consultas de clientes y respuestas del resolvedor</p></div><span className="plain-count">{events.length} cargados</span></div>
      {events.length === 0 ? <div className="empty-table" role="status"><ListChecks size={20} /><strong>No hay actividad DNS todavía</strong><span>Configura dnsmasq_syslog en el agente y habilita log-queries en dnsmasq para empezar.</span></div> : <div className="table-scroll"><table><thead><tr><th>TIPO</th><th>DOMINIO</th><th>CONSULTA / RESPUESTA</th><th>HOST</th><th>CLIENTE</th><th>FECHA</th></tr></thead><tbody>
        {events.map(({ event_id, observed_at, payload }) => <tr key={event_id}><td>{eventLabel(payload.event_type)}</td><td className="rule-cell"><code>{display(payload.attributes.domain)}</code></td><td>{display(payload.attributes.query_type)}<small>{eventDetail(payload.attributes.answer ?? payload.attributes.message)}</small></td><td>{payload.host.hostname}</td><td className="mono-cell">{display(payload.src_ip)}</td><td>{observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(observed_at)) : '—'}</td></tr>)}
      </tbody></table></div>}
      <div className="panel-footnote"><span>Hasta 100 eventos DNS recientes.</span><strong>La respuesta de dnsmasq no incluye siempre el cliente original.</strong></div>
    </section>
  </>;
}

function bytes(value: unknown) {
  if (typeof value !== 'number') return '—';
  return new Intl.NumberFormat('es-MX', { notation: 'compact', maximumFractionDigits: 1 }).format(value) + ' B';
}

function FirewallOverview({ source, agents, events, summary }: { source: PlannedSource; agents: AgentHealth[]; events: SecurityEvent[]; summary: ReportSummary }) {
  const configured = (source.collectorIds ?? []).flatMap((sourceId) => agents.flatMap((agent) =>
    (agent.health.sources ?? []).filter((health) => health.source_id === sourceId).map((health) => ({ ...health, agent_id: agent.agent_id })),
  ));
  const metrics = summary.firewall;
  const actions = metrics.bouncer_actions;
  return <>
    <section className="panel auth-health-panel" aria-labelledby="firewall-health-title">
      <div className="panel-heading"><div><h2 id="firewall-health-title">Estado de los recolectores</h2><p className="panel-subtitle">Motor y configuración CrowdSec, UFW, firewall bouncer y Nginx</p></div><span className="plain-count">{configured.length} fuentes reportadas</span></div>
      <div className="auth-source-list">{(source.collectorIds ?? []).map((sourceId) => {
        const labels: Record<string, string> = { 'crowdsec-alerts': 'CrowdSec · alertas JSON', 'crowdsec-main-log': 'CrowdSec · log principal', 'crowdsec-config': 'CrowdSec · config.yaml', 'crowdsec-acquis-config': 'CrowdSec · acquis.yaml', 'crowdsec-collections': 'CrowdSec · colecciones', 'crowdsec-parsers': 'CrowdSec · parsers', 'crowdsec-data': 'CrowdSec · datos (metadatos)', 'crowdsec-firewall-bouncer': 'CrowdSec · firewall bouncer', 'nginx-bouncer': 'Nginx · error.log', 'ufw-rules': 'UFW · reglas IPv4/IPv6' };
        const label = labels[sourceId] ?? sourceId;
        const reports = configured.filter((item) => item.source_id === sourceId);
        return <div className="auth-source-row" key={sourceId}>
          <span className={`coverage-dot ${reports.some((item) => item.status === 'healthy') ? 'coverage-dot--ready' : ''}`} /><strong>{label}</strong>
          {reports.length ? <span>{reports.map((item) => `${item.agent_id}: ${item.lines_read.toLocaleString('es-MX')} líneas, ${item.events_parsed.toLocaleString('es-MX')} eventos, ${item.parse_errors.toLocaleString('es-MX')} errores`).join(' · ')}</span> : <span>Sin configurar en agentes</span>}
          <small>{reports.length ? reports.map((item) => item.status === 'healthy' ? 'Operativo' : item.status === 'unavailable' ? 'Log no disponible' : 'Revisar recolector').join(' · ') : 'Pendiente'}</small>
        </div>;
      })}</div>
      {configured.some((item) => item.message) && <p className="auth-health-message">{configured.filter((item) => item.message).map((item) => `${item.source_id}: ${item.message}`).join(' · ')}</p>}
    </section>
    <section className="metric-grid auth-metric-grid" aria-label="Métricas de firewall y bouncers">
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Decisiones registradas</span></div><div className="metric-value">{metrics.decisions.toLocaleString('es-MX')}</div><div className="metric-detail">Procedentes de alertas CrowdSec</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Activas / vencidas</span></div><div className="metric-value">{metrics.active_decisions.toLocaleString('es-MX')} / {metrics.expired_decisions.toLocaleString('es-MX')}</div><div className="metric-detail">{metrics.decisions_without_expiry.toLocaleString('es-MX')} sin vencimiento conocido</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Bloqueos CrowdSec en Nginx</span></div><div className="metric-value">{metrics.nginx_blocks_observed.toLocaleString('es-MX')}</div><div className="metric-detail">Denegaciones reconocidas en Nginx error.log</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Respuestas Nginx 403</span></div><div className="metric-value">{metrics.nginx_403_responses.toLocaleString('es-MX')}</div><div className="metric-detail">{metrics.nginx_decision_correlated_ips.toLocaleString('es-MX')} IPs con decisión CrowdSec previa · {metrics.bouncer_errors.toLocaleString('es-MX')} errores de bouncer</div></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-label">Errores del motor CrowdSec</span></div><div className="metric-value">{metrics.crowdsec_engine_errors.toLocaleString('es-MX')}</div><div className="metric-detail">Errores y advertencias importantes del log principal</div></article>
    </section>
    <section className="panel events-panel auth-events-panel">
      <div className="panel-heading"><div><h2>Reglas configuradas en UFW</h2><p className="panel-subtitle">Reglas IPv4/IPv6 leídas del archivo local de configuración por servidor</p></div><span className="plain-count">{metrics.ufw_hosts.reduce((sum, host) => sum + host.rule_count, 0)} reglas</span></div>
      {metrics.ufw_hosts.length === 0 ? <div className="empty-table" role="status"><ListChecks size={20} /><strong>Sin configuración UFW recibida</strong><span>Habilita ufw-rules en el agente y concede lectura a /etc/ufw/ufw.conf, user.rules y user6.rules.</span></div> : <div className="ufw-host-list">{metrics.ufw_hosts.map((host) => <section className="ufw-host-section" key={host.host_id}>
        <div className="panel-heading"><div><h3>{host.hostname}</h3><p className="panel-subtitle">UFW: {host.enabled === true ? 'habilitado en configuración' : host.enabled === false ? 'deshabilitado en configuración' : 'estado desconocido'} · {host.rule_count} reglas · actualizado {host.observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(host.observed_at)) : '—'}</p></div><span className="plain-count">{host.host_id}</span></div>
        {host.rules.length ? <div className="table-scroll"><table><thead><tr><th>#</th><th>FAMILIA</th><th>ACCIÓN</th><th>PROTOCOLO / PUERTO</th><th>ORIGEN</th><th>DESTINO</th><th>DIRECCIÓN</th><th>APLICACIÓN / COMENTARIO</th></tr></thead><tbody>{host.rules.map((rule) => <tr key={`${rule.family}-${rule.number}`}><td>{rule.number}</td><td>{rule.family}</td><td><strong>{rule.action}</strong></td><td>{rule.protocol} / {rule.ports}</td><td className="mono-cell">{rule.source}{rule.source_port !== 'any' ? `:${rule.source_port}` : ''}</td><td className="mono-cell">{rule.destination}</td><td>{rule.direction}</td><td>{display(rule.application)}{rule.comment ? <small>{rule.comment}</small> : null}</td></tr>)}</tbody></table></div> : <div className="compact-empty"><strong>No hay reglas de usuario guardadas</strong><span>Los perfiles y reglas predeterminadas de UFW no se incluyen en esta lista.</span></div>}
      </section>)}</div>}
      <div className="panel-footnote"><span>Vista de reglas persistidas en UFW; no consulta el estado efectivo de iptables/nftables.</span><strong>Solo lectura</strong></div>
    </section>
    <section className="web-detail-grid">
      <article className="panel integration-detail"><div className="integration-detail-heading"><ListChecks size={17} /><h2>Actividad del bouncer de firewall</h2></div>
        {actions.length ? <ul>{actions.map(({ action, count }) => <li key={action}><strong>{eventLabel(`firewall_bouncer_${action}`)}</strong> · {count.toLocaleString('es-MX')}</li>)}</ul> : <p>Las altas y retiradas aparecerán al recibir el log de CrowdSec firewall bouncer.</p>}
      </article>
      <article className="panel integration-detail"><div className="integration-detail-heading"><Target size={17} /><h2>Cómo interpretar esta vista</h2></div>
        <p>Las decisiones de CrowdSec muestran lo que el motor solicitó. El error.log de Nginx da evidencia directa si el bouncer registra una denegación; access.log muestra respuestas 403 y permite correlacionar IPs con decisiones previas.</p>
        <p>El bouncer de firewall informa altas, retiradas y errores mediante su log de servicio. Una respuesta 403 por sí sola no se atribuye a CrowdSec.</p>
      </article>
    </section>
    <section className="panel events-panel auth-events-panel">
      <div className="panel-heading"><div><h2>Decisiones y actividad reciente</h2><p className="panel-subtitle">Alertas, log principal, firewall bouncer y Nginx</p></div><span className="plain-count">{events.length} cargados</span></div>
      {events.length === 0 ? <div className="empty-table" role="status"><ListChecks size={20} /><strong>No hay decisiones ni actividad de bouncers</strong><span>Configura crowdsec-alerts, crowdsec-main-log, crowdsec-firewall-bouncer y Nginx error.log en el agente para iniciar la ingesta.</span></div> : <div className="table-scroll"><table><thead><tr><th>ACTIVIDAD</th><th>IP / DESTINO</th><th>HOST</th><th>DETALLE</th><th>FECHA</th></tr></thead><tbody>
        {events.map(({ event_id, observed_at, payload }) => <tr key={event_id}><td>{eventLabel(payload.event_type)}<small>{display(payload.attributes.action ?? payload.attributes.decision_type)}</small></td><td className="mono-cell">{display(payload.src_ip ?? payload.attributes.decision_target)}</td><td>{payload.host.hostname}</td><td className="rule-cell">{display(payload.attributes.scenario ?? payload.rule_name)}<small>{eventDetail(payload.attributes.message)}</small></td><td>{observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(observed_at)) : '—'}</td></tr>)}
      </tbody></table></div>}
      <div className="panel-footnote"><span>Hasta 100 registros recientes de CrowdSec, firewall bouncer y Nginx.</span><strong>Las decisiones no prueban por sí solas que un bloqueo se aplicó.</strong></div>
    </section>
  </>;
}

function TelemetryOverview({ source, agents, summary }: { source: PlannedSource; agents: AgentHealth[]; summary: ReportSummary }) {
  const reports = (source.collectorIds ?? []).flatMap((sourceId) => agents.flatMap((agent) =>
    (agent.health.sources ?? []).filter((health) => health.source_id === sourceId).map((health) => ({ ...health, agent_id: agent.agent_id })),
  ));
  const latest = summary.host_telemetry.latest;
  const sensorSources = agents.flatMap((agent) => (agent.health.sources ?? []).map((health) => ({ ...health, agent_id: agent.agent_id })));
  return <>
    <section className="panel auth-health-panel" aria-labelledby="telemetry-health-title">
      <div className="panel-heading"><div><h2 id="telemetry-health-title">Estado de la telemetría</h2><p className="panel-subtitle">Muestras periódicas recolectadas localmente por el servicio del agente</p></div><span className="plain-count">{summary.host_telemetry.samples} hosts con muestra</span></div>
      <div className="auth-source-list">{reports.length ? reports.map((item) => <div className="auth-source-row" key={`${item.agent_id}-${item.source_id}`}>
        <span className={`coverage-dot ${item.status === 'healthy' ? 'coverage-dot--ready' : ''}`} /><strong>{item.agent_id}</strong>
        <span>{item.events_parsed.toLocaleString('es-MX')} muestras · actualizada {item.last_event_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(item.last_event_at)) : 'sin datos'}</span>
        <small>{item.status === 'healthy' ? 'Operativo' : item.status === 'unavailable' ? 'No disponible' : 'Revisar agente'}</small>
      </div>) : <div className="empty-table" role="status"><strong>Sin agentes con telemetría configurada</strong><span>Habilita host-telemetry en agent.toml y despliega el servicio actualizado en los hosts.</span></div>}</div>
    </section>
    <section className="panel auth-health-panel" aria-labelledby="sensor-health-title">
      <div className="panel-heading"><div><h2 id="sensor-health-title">Salud de sensores</h2><p className="panel-subtitle">Estado reportado por los recolectores de seguridad y sistema</p></div><span className="plain-count">{sensorSources.length} fuentes</span></div>
      {sensorSources.length ? <div className="auth-source-list">{sensorSources.map((item) => <div className="auth-source-row" key={`${item.agent_id}-${item.source_id}`}>
        <span className={`coverage-dot ${item.status === 'healthy' ? 'coverage-dot--ready' : ''}`} /><strong>{item.agent_id} · {item.source_id}</strong>
        <span>{item.lines_read.toLocaleString('es-MX')} líneas · {item.events_parsed.toLocaleString('es-MX')} eventos · {item.parse_errors.toLocaleString('es-MX')} errores</span>
        <small>{item.status === 'healthy' ? 'Operativo' : item.status === 'unavailable' ? 'No disponible' : 'Revisar recolector'}</small>
      </div>)}</div> : <div className="empty-table" role="status"><strong>No hay estado de sensores reportado</strong><span>Al conectar agentes aparecerán las fuentes configuradas y sus errores de lectura.</span></div>}
    </section>
    {latest.length === 0 ? <section className="panel empty-table" role="status"><strong>Aún no hay muestras de recursos</strong><span>Al conectar un agente, esta sección mostrará CPU, memoria, discos, tráfico de red y presencia de procesos configurados.</span></section> : <section className="telemetry-host-grid" aria-label="Métricas por host">{latest.map((host) => {
      const metrics = host.metrics as { cpu?: { used_percent?: number | null }; memory?: { used_percent?: number | null; used_bytes?: number; total_bytes?: number }; disks?: Array<{ mount: string; used_percent?: number; used_bytes?: number; total_bytes?: number; error?: string }>; network?: Array<{ interface: string; rx_bytes_per_second: number; tx_bytes_per_second: number }>; services?: Array<{ name: string; active: boolean }> };
      return <article className="panel telemetry-host-card" key={host.host_id}>
        <div className="panel-heading"><div><h2>{host.hostname}</h2><p className="panel-subtitle">Última muestra: {host.observed_at ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(host.observed_at)) : '—'}</p></div><span className="plain-count">{host.host_id}</span></div>
        <div className="telemetry-resource-grid">
          <div><span>CPU</span><strong>{display(metrics.cpu?.used_percent)}{metrics.cpu?.used_percent != null ? '%' : ''}</strong></div>
          <div><span>Memoria</span><strong>{display(metrics.memory?.used_percent)}{metrics.memory?.used_percent != null ? '%' : ''}</strong><small>{bytes(metrics.memory?.used_bytes)} / {bytes(metrics.memory?.total_bytes)}</small></div>
        </div>
        <div className="telemetry-detail"><h3>Discos</h3>{metrics.disks?.length ? metrics.disks.map((disk) => <p key={disk.mount}><strong>{disk.mount}</strong> · {disk.error ?? `${display(disk.used_percent)}% · ${bytes(disk.used_bytes)} / ${bytes(disk.total_bytes)}`}</p>) : <p>Sin datos</p>}</div>
        <div className="telemetry-detail"><h3>Red · bytes por segundo</h3>{metrics.network?.length ? metrics.network.map((iface) => <p key={iface.interface}><strong>{iface.interface}</strong> · ↓ {bytes(iface.rx_bytes_per_second)}/s · ↑ {bytes(iface.tx_bytes_per_second)}/s</p>) : <p>Sin datos</p>}</div>
        <div className="telemetry-detail"><h3>Procesos configurados</h3>{metrics.services?.length ? metrics.services.map((service) => <p key={service.name}><span className={`coverage-dot ${service.active ? 'coverage-dot--ready' : ''}`} />{service.name} · {service.active ? 'Activo' : 'No detectado'}</p>) : <p>No se configuraron procesos para monitorear.</p>}</div>
      </article>;
    })}</section>}
  </>;
}

export function SourceDetail({ source, agents = [], events = [], summary, demoMode = false, selectedHostId = '' }: { source: PlannedSource; agents?: AgentHealth[]; events?: SecurityEvent[]; summary?: ReportSummary; demoMode?: boolean; selectedHostId?: string }) {
  const Icon = source.icon;
  const available = source.implementationAvailable === true;
  const [moreOpen, setMoreOpen] = useState(false);
  const [reportsOpen, setReportsOpen] = useState(false);
  const closeReports = useCallback(() => setReportsOpen(false), []);

  return <div className="page-stack">
    <section className="welcome-row">
      <div><h1>{source.title}</h1><p>{source.description}</p></div>
      <div className="welcome-actions">
        <div className="range-chip"><CircleDashed size={15} /><span>{available ? 'Disponible para configurar' : 'Por implementar'}</span></div>
        <button className="button-secondary reports-trigger" onClick={() => setReportsOpen(true)} aria-haspopup="dialog"><FileText size={15} />Reportes</button>
      </div>
    </section>

    <ReportDrawer open={reportsOpen} title={source.title} onClose={closeReports}>
      <MonthlyReport sectionId={source.id} sectionTitle={source.title} hosts={agents.map((agent) => agent.agent_id)} lockedHostId={selectedHostId} demoMode={demoMode} />
    </ReportDrawer>

    {source.id === 'authentication' && <AuthenticationOverview source={source} agents={agents} events={events} />}
    {source.id === 'web' && summary && <WebOverview source={source} agents={agents} events={events} summary={summary} />}
    {source.id === 'telemetry' && summary && <TelemetryOverview source={source} agents={agents} summary={summary} />}
    {source.id === 'firewall' && summary && <FirewallOverview source={source} agents={agents} events={events} summary={summary} />}
    {source.id === 'dns' && summary && <DNSOverview source={source} agents={agents} events={events} summary={summary} />}
    {source.id === 'threat_intel' && summary && <ThreatIntelOverview summary={summary} />}

    <details className="source-more" open={moreOpen} onToggle={(event) => setMoreOpen(event.currentTarget.open)}>
      <summary><span className="source-more-label">{moreOpen ? 'Ver menos' : 'Ver más'}</span><span className="source-more-symbol" aria-hidden="true">{moreOpen ? '−' : '+'}</span></summary>
      <div className="source-more-content">
        <section className="integration-status panel" aria-label="Estado de la integración">
          <span className="integration-status-icon"><Icon size={21} /></span>
          <div><h2>{available ? source.id === 'threat_intel' ? 'Enriquecimiento CTI disponible' : 'Recolector disponible' : 'Integración pendiente'}</h2><p>{available ? source.id === 'web' ? 'El agente lee los logs Nginx access.log y error.log. Configura web-access y web-error, y despliega la actualización en cada host.' : source.id === 'telemetry' ? 'El agente registra CPU, memoria, discos, tráfico de red y presencia de procesos configurados. Agrega host-telemetry en agent.toml y despliega la actualización.' : source.id === 'firewall' ? 'El agente lee reglas guardadas de UFW y los logs del firewall bouncer y de Nginx. Configura ufw-rules, concede lectura a /etc/ufw y despliega el agente.' : source.id === 'dns' ? 'El agente analiza consultas, respuestas y errores de dnsmasq desde syslog. Habilita log-queries, configura dnsmasq-queries y despliega la actualización.' : source.id === 'threat_intel' ? 'El hub descarga indicadores recientes de ThreatFox cuando se configura una Auth-Key y los cruza con eventos guardados localmente.' : 'El agente ya puede leer y normalizar estos logs. Habilita linux-auth y linux-syslog en agent.toml y despliega la actualización en cada host.' : 'Esta fuente todavía no envía datos al hub ni aparece en los reportes.'}</p></div>
          <span className={`planned-source-status ${available ? 'planned-source-status--available' : ''}`}><i />{available ? source.id === 'threat_intel' ? 'Configurar feed' : 'Configurar agente' : 'Por implementar'}</span>
        </section>
        <section className="integration-detail-grid">
          <article className="panel integration-detail">
            <div className="integration-detail-heading"><ListChecks size={17} /><h2>Datos que incluirá</h2></div>
            <ul>{source.signals.map((signal) => <li key={signal}>{signal}</li>)}</ul>
          </article>
          <article className="panel integration-detail">
            <div className="integration-detail-heading"><Target size={17} /><h2>Aporte al reporte</h2></div>
            <p>{source.reportImpact}</p>
            <h3>Métricas relacionadas</h3>
            <ul>{source.metrics.map((metric) => <li key={metric}>{metric}</li>)}</ul>
          </article>
        </section>
      </div>
    </details>
  </div>;
}
