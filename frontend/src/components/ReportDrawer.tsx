import { FileText, X } from 'lucide-react';
import { useEffect, useRef, type ReactNode } from 'react';

/** Panel lateral para acciones secundarias de una sección (p. ej. reportes mensuales). */
export function ReportDrawer({ open, title, onClose, children }: { open: boolean; title: string; onClose: () => void; children: ReactNode }) {
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const previousFocus = document.activeElement as HTMLElement | null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    closeRef.current?.focus();
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.style.overflow = previousOverflow;
      previousFocus?.focus();
    };
  }, [open, onClose]);

  if (!open) return null;
  return <div className="report-drawer-layer">
    <button className="report-drawer-scrim" aria-label="Cerrar reportes" tabIndex={-1} onClick={onClose} />
    <aside className="report-drawer" role="dialog" aria-modal="true" aria-labelledby="report-drawer-title">
      <header className="report-drawer-header">
        <div><span className="report-icon"><FileText size={17} /></span><div><h2 id="report-drawer-title">Reportes</h2><p>{title}</p></div></div>
        <button ref={closeRef} className="icon-step" onClick={onClose} aria-label="Cerrar reportes"><X size={17} /></button>
      </header>
      <div className="report-drawer-body">{children}</div>
    </aside>
  </div>;
}
