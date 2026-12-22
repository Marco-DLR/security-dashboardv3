import { BarChart3, BookOpen, Boxes, LayoutDashboard, ListX, Radar, ShieldAlert } from 'lucide-react';
import { Fragment } from 'react';
import { plannedSources } from '../data/sources';
import type { Page } from '../types';

const navigation: Array<{ id: Page; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Resumen', icon: LayoutDashboard },
  { id: 'events', label: 'Eventos', icon: Radar },
  { id: 'hosts', label: 'Hosts y sensores', icon: Boxes },
  { id: 'reports', label: 'Reportes', icon: BarChart3 },
];

export function Sidebar({ page, onNavigate, open, onClose }: {
  page: Page; onNavigate: (page: Page) => void; open: boolean; onClose: () => void;
}) {
  return <>
    {open && <button className="scrim" aria-label="Cerrar menú" onClick={onClose} />}
    <aside className={`sidebar ${open ? 'sidebar--open' : ''}`} aria-label="Navegación principal">
      <div className="brand-lockup">
        <div className="brand-mark"><img src="/yankuilotl-mark.png" alt="" aria-hidden="true" /></div>
        <div><strong>Yankuilotl</strong><span>MONITOREO DE SEGURIDAD</span></div>
        <button className="icon-button sidebar-close" aria-label="Cerrar menú" onClick={onClose}>×</button>
      </div>
      <div className="nav-label">MONITOREO</div>
      <nav className="nav-list" aria-label="Secciones de monitoreo">
        {navigation.map(({ id, label, icon: Icon }) => <button key={id} className={`nav-item ${page === id ? 'nav-item--active' : ''}`} onClick={() => { onNavigate(id); onClose(); }} aria-current={page === id ? 'page' : undefined}>
          <Icon size={17} strokeWidth={1.8} /><span>{label}</span>
        </button>)}
      </nav>
      <div className="nav-label nav-label--sources">FUENTES DE DATOS</div>
      <nav className="nav-list source-nav" aria-label="Secciones de fuentes de datos">
        {plannedSources.map(({ id, menuLabel, icon: Icon, implementationAvailable }) => <Fragment key={id}><button className={`nav-item ${page === id ? 'nav-item--active' : ''}`} onClick={() => { onNavigate(id); onClose(); }} aria-current={page === id ? 'page' : undefined}>
          <Icon size={17} strokeWidth={1.8} /><span>{menuLabel}</span><i className={`source-nav-status ${implementationAvailable ? 'source-nav-status--available' : ''}`} aria-label={implementationAvailable ? 'Disponible para configurar' : 'Por implementar'} />
        </button>
        {id === 'firewall' && <button className={`nav-item ${page === 'crowdsec' ? 'nav-item--active' : ''}`} onClick={() => { onNavigate('crowdsec'); onClose(); }} aria-current={page === 'crowdsec' ? 'page' : undefined}>
          <ShieldAlert size={17} strokeWidth={1.8} /><span>CrowdSec</span><i className="source-nav-status source-nav-status--available" aria-label="Disponible para configurar" />
        </button>}</Fragment>)}
      </nav>
      <div className="nav-label nav-label--guide">GUÍA</div>
      <nav className="nav-list" aria-label="Guías e información">
        <button className={`nav-item ${page === 'information' ? 'nav-item--active' : ''}`} onClick={() => { onNavigate('information'); onClose(); }} aria-current={page === 'information' ? 'page' : undefined}>
          <BookOpen size={17} strokeWidth={1.8} /><span>Información importante</span>
        </button>
        <button className={`nav-item ${page === 'whitelist' ? 'nav-item--active' : ''}`} onClick={() => { onNavigate('whitelist'); onClose(); }} aria-current={page === 'whitelist' ? 'page' : undefined}>
          <ListX size={17} strokeWidth={1.8} /><span>Whitelist</span>
        </button>
      </nav>
      <div className="sidebar-bottom">
        <div className="sidebar-scope"><strong>Fuentes integradas</strong><span>Suricata · CrowdSec · Auth · Nginx · Bouncers · Telemetría</span></div>
        <div className="sidebar-version">Primera versión · v0.1.0</div>
      </div>
    </aside>
  </>;
}
