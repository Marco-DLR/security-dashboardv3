import { BarChart3, Boxes, CircleHelp, Command, FileText, LayoutDashboard, Radar, Settings2 } from 'lucide-react';

export type Page = 'overview' | 'events' | 'hosts' | 'reports';

const navigation = [
  { id: 'overview', label: 'Resumen', icon: LayoutDashboard },
  { id: 'events', label: 'Eventos', icon: Radar },
  { id: 'hosts', label: 'Hosts y sensores', icon: Boxes },
  { id: 'reports', label: 'Reportes', icon: BarChart3 },
] as const;

export function Sidebar({ page, onNavigate, open, onClose }: {
  page: Page; onNavigate: (page: Page) => void; open: boolean; onClose: () => void;
}) {
  return <>
    {open && <button className="scrim" aria-label="Cerrar menú" onClick={onClose} />}
    <aside className={`sidebar ${open ? 'sidebar--open' : ''}`} aria-label="Navegación principal">
      <div className="brand-lockup">
        <div className="brand-mark"><Command size={20} strokeWidth={2.4} /></div>
        <div><strong>Yankuilotl</strong><span>SECURITY OPERATIONS</span></div>
        <button className="icon-button sidebar-close" aria-label="Cerrar menú" onClick={onClose}>×</button>
      </div>
      <div className="workspace-switch"><span className="workspace-dot" /><span><small>ESPACIO DE TRABAJO</small><strong>Infraestructura TI</strong></span><span className="chevron">⌄</span></div>
      <div className="nav-label">OPERACIÓN</div>
      <nav className="nav-list">
        {navigation.map(({ id, label, icon: Icon }) => <button key={id} className={`nav-item ${page === id ? 'nav-item--active' : ''}`} onClick={() => { onNavigate(id); onClose(); }} aria-current={page === id ? 'page' : undefined}>
          <Icon size={17} strokeWidth={1.8} /><span>{label}</span>{id === 'events' && <span className="nav-live-dot" aria-label="Actualización activa" />}
        </button>)}
      </nav>
      <div className="nav-label nav-label--lower">ADMINISTRACIÓN</div>
      <nav className="nav-list">
        <button className="nav-item" disabled><Settings2 size={17} strokeWidth={1.8} /><span>Configuración</span></button>
        <button className="nav-item" disabled><FileText size={17} strokeWidth={1.8} /><span>Fuentes de datos</span></button>
      </nav>
      <div className="sidebar-bottom">
        <div className="help-card"><div className="help-icon"><CircleHelp size={16} /></div><div><strong>Centro de ayuda</strong><span>Guías y documentación</span></div><span className="arrow">↗</span></div>
        <div className="user-profile"><div className="avatar">IT</div><div className="user-copy"><strong>Operaciones TI</strong><span>Analista de seguridad</span></div><button className="icon-button more-button" aria-label="Opciones de usuario">···</button></div>
      </div>
    </aside>
  </>;
}
