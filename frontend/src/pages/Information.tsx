import { BookOpen, Cable, CheckCircle2, Database, Download, FileCode2, FileText, HardDrive, KeyRound, Server, ShieldCheck } from 'lucide-react';
import { plannedSources } from '../data/sources';
import type { Page, SourcePage } from '../types';

const documents = [
  { path: 'README.md', description: 'Despliegue del panel central con Docker Compose.' },
  { path: 'agent/README.md', description: 'Instalación, systemd, permisos y configuración de los recolectores.' },
  { path: 'hub/README.md', description: 'Configuración, API, retención y almacenamiento del hub.' },
  { path: 'docs/architecture.md', description: 'Arquitectura, flujo de datos y límites de confianza.' },
  { path: 'docs/onboard-staging-agent.md', description: 'Pasos para conectar el host de pruebas.' },
];

export function Information({ onNavigate }: { onNavigate: (page: Page) => void }) {
  return <div className="page-stack">
    <section className="welcome-row">
      <div><h1>Información importante</h1><p>Guía rápida del hub, los agentes, sus fuentes de datos y la operación de la plataforma.</p></div>
      <div className="range-chip"><BookOpen size={15} /><span>Guía de operación</span></div>
    </section>

    <section className="information-flow" aria-label="Flujo de datos">
      <article className="panel information-flow-step"><span><Server size={18} /></span><div><strong>Agente en cada host</strong><p>Servicio Python persistente bajo systemd; lee los registros locales configurados.</p></div></article>
      <Cable className="information-flow-arrow" size={18} aria-hidden="true" />
      <article className="panel information-flow-step"><span><ShieldCheck size={18} /></span><div><strong>Hub central</strong><p>Consulta a los agentes por HTTPS dentro de Tailscale y normaliza los eventos.</p></div></article>
      <Cable className="information-flow-arrow" size={18} aria-hidden="true" />
      <article className="panel information-flow-step"><span><Database size={18} /></span><div><strong>PostgreSQL</strong><p>Guarda los eventos recibidos y los reportes mensuales generados.</p></div></article>
    </section>

    <section className="panel information-paths">
      <div className="information-section-heading"><div><h2>Archivos y rutas que puede leer el agente</h2><p>Se habilitan por host en su archivo <code>agent.toml</code>; concede únicamente los permisos necesarios.</p></div><FileCode2 size={17} /></div>
      <div className="information-path-list">
        <div><strong>Suricata</strong><code>/var/log/suricata/eve.json</code><span>Eventos de seguridad de red.</span></div>
        <div><strong>CrowdSec</strong><code>/var/log/crowdsec.log* · /var/log/crowdsec/*.json</code><span>Log del motor y alertas JSON opcionales. Configuración y datos de CrowdSec se inventarían solo como metadatos.</span></div>
        <div><strong>Autenticación y sistema</strong><code>/var/log/auth.log · /var/log/syslog</code><span>SSH, PAM, sudo/su, errores de servicio y sistema. Las rutas cambian según la distribución.</span></div>
        <div><strong>Proxy web / Nginx</strong><code>/var/log/nginx/access.log · /var/log/nginx/error.log</code><span>Solicitudes, errores HTTP y mensajes de bouncers integrados.</span></div>
        <div><strong>Firewall UFW</strong><code>/etc/ufw/ufw.conf · user.rules · user6.rules</code><span>Reglas persistidas IPv4/IPv6; la vista no consulta el estado efectivo de nftables/iptables.</span></div>
        <div><strong>DNS dnsmasq</strong><code>/var/log/syslog</code><span>Requiere habilitar <code>log-queries</code>; algunas distribuciones usan otro archivo syslog.</span></div>
      </div>
    </section>

    <section className="information-section">
      <div className="information-section-heading"><div><h2>Secciones de monitoreo</h2><p>Abre una sección para ver su cobertura, salud y reporte mensual.</p></div><span>{plannedSources.length} secciones</span></div>
      <div className="information-source-grid">
        {plannedSources.map(({ id, title, icon: Icon, description, signals, implementationAvailable }) => <article className="panel information-source-card" key={id}>
          <div className="information-source-heading"><span><Icon size={17} /></span><div><h3>{title}</h3><small>{id === 'threat_intel' ? 'Enriquecimiento desde el hub' : 'Recolector local del agente'}</small></div><CheckCircle2 size={15} className="information-ready" aria-label={implementationAvailable ? 'Implementado' : 'Pendiente'} /></div>
          <p>{description}</p>
          <ul>{signals.slice(0, 3).map((signal) => <li key={signal}>{signal}</li>)}</ul>
          <button className="button-secondary information-open" onClick={() => onNavigate(id as SourcePage)}>Abrir sección</button>
        </article>)}
      </div>
    </section>

    <section className="information-section information-ops-grid">
      <article className="panel information-guide-card">
        <div className="information-section-heading"><div><h2>Guía rápida de despliegue</h2><p>La plataforma central corre en Docker; los agentes se instalan como servicio Linux.</p></div><HardDrive size={17} /></div>
        <ol className="information-steps">
          <li><strong>Configura el servidor central</strong><span>Copia <code>.env.example</code> a <code>.env</code>, configura credenciales y puerto, y arranca los contenedores.</span><code>docker compose up -d --build</code></li>
          <li><strong>Prepara el agente en cada servidor</strong><span>Define <code>agent_id</code>, rutas de logs, token, certificado TLS y URL del hub en el TOML y el archivo de entorno.</span><code>sudo systemctl enable --now yankuilotl-agent.service</code></li>
          <li><strong>Concede acceso mínimo a los logs</strong><span>El servicio necesita lectura de logs y permisos de recorrido de directorios. Consulta los ejemplos ACL del README del agente.</span></li>
          <li><strong>Verifica el estado</strong><span>Usa «Hosts y sensores» para revisar conectividad, salud por fuente, errores de lectura y cola pendiente.</span></li>
        </ol>
      </article>
      <article className="panel information-guide-card">
        <div className="information-section-heading"><div><h2>Datos, seguridad y retención</h2><p>Comportamiento actual del sistema</p></div><KeyRound size={17} /></div>
        <div className="information-facts">
          <div><strong>Transporte</strong><span>HTTPS con verificación TLS y acceso de red mediante Tailscale.</span></div>
          <div><strong>Credenciales</strong><span>Usa un token distinto para cada agente; guarda secretos en archivos de entorno fuera de Git.</span></div>
          <div><strong>Retención</strong><span>Alertas, errores, accesos y fallos de autenticación se guardan 60 días. El detalle rutinario (visitas web normales, telemetría y sesiones) se elimina a los 7 días y queda su conteo diario para los reportes.</span></div>
          <div><strong>Reportes guardados</strong><span>Se conservan por sección y mes. Si vencen los eventos originales, el reporte se puede consultar, pero ya no regenerar con esos datos.</span></div>
          <div><strong>Lectura de fuentes</strong><span>Los agentes procesan los archivos locales y envían eventos normalizados; el hub no necesita SSH hacia los hosts.</span></div>
        </div>
      </article>
    </section>

    <section className="panel information-example-report">
      <div className="information-section-heading"><span className="information-example-icon"><FileText size={17} /></span><div><h2>Ejemplo de reporte mensual</h2><p>Una muestra del resumen de seguridad, hallazgos, cobertura y recomendaciones.</p></div></div>
      <div className="information-example-action"><span>PDF · Noviembre 2026 · Contiene datos ficticios; no representa actividad real.</span><a className="button-secondary" href="/reportes/ejemplo-reporte-mensual-demostracion.pdf" download="yankuilotl-reporte-demostracion-noviembre-2026.pdf"><Download size={15} />Descargar ejemplo</a></div>
    </section>

    <section className="panel information-documents">
      <div className="information-section-heading"><div><h2>Documentación del repositorio</h2><p>Guías fuente para instalación, configuración y operación.</p></div><FileCode2 size={17} /></div>
      <div className="information-document-grid">{documents.map((document) => <article key={document.path}><FileCode2 size={15} /><div><strong>{document.path}</strong><span>{document.description}</span></div></article>)}</div>
      <p className="information-doc-note">Estos archivos se encuentran en el repositorio y no se publican como enlaces web en el panel.</p>
    </section>
  </div>;
}
