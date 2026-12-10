import { useCallback, useEffect, useRef, useState } from 'react';
import { Download, FileText, Printer, RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { MonthlyReport } from '../types';

function currentMonth() {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—';
}

function titleCase(value: string) {
  return value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function MonthlyReport({ sectionId, title, hostId, demoMode = false }: { sectionId: string; title: string; hostId?: string; demoMode?: boolean }) {
  const reportKey = hostId ? `host-${hostId}-${sectionId}` : sectionId;
  const panelRef = useRef<HTMLElement>(null);
  const [period, setPeriod] = useState(currentMonth);
  const [report, setReport] = useState<MonthlyReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = useCallback(async (signal?: AbortSignal) => {
    if (demoMode) {
      setReport(null);
      setNotice('La demostración usa servidores ficticios; los reportes no se consultan ni se guardan.');
      return;
    }
    setLoading(true);
    setError('');
    setNotice('');
    try {
      const saved = hostId ? await api.hostMonthlyReport(hostId, period, signal, sectionId) : await api.monthlyReport(sectionId, period, signal);
      setReport(saved);
      if (!saved) setNotice('Todavía no existe un reporte guardado para este mes.');
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === 'AbortError') return;
      setError(cause instanceof Error ? cause.message : 'No se pudo cargar el reporte.');
    } finally {
      setLoading(false);
    }
  }, [demoMode, hostId, period, sectionId]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  async function generate() {
    if (demoMode) return;
    setGenerating(true);
    setError('');
    setNotice('');
    try {
      setReport(hostId ? await api.generateHostMonthlyReport(hostId, period, sectionId) : await api.generateMonthlyReport(sectionId, period));
      setNotice('Reporte mensual generado y guardado.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'No se pudo generar el reporte.');
    } finally {
      setGenerating(false);
    }
  }

  function download() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `yankuilotl-${hostId ? `host-${hostId}-${sectionId}` : sectionId}-${period}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  function printReport() {
    const panel = panelRef.current;
    if (!panel) return;
    panel.classList.add('monthly-report-print-target');
    window.addEventListener('afterprint', () => panel.classList.remove('monthly-report-print-target'), { once: true });
    window.print();
  }

  return <section ref={panelRef} className="monthly-report-panel panel" data-monthly-report={reportKey} aria-labelledby={`monthly-report-${reportKey}`}>
    <div className="monthly-report-print-brand" aria-hidden="true"><img src="/yankuilotl-mark.png" alt="" /><div><strong>YANKUILOTL SOC</strong><span>Centro de monitoreo de seguridad</span></div><span className="monthly-report-print-kind">REPORTE MENSUAL</span></div>
    <div className="monthly-report-heading"><div><span className="report-icon"><FileText size={18} /></span><div><h2 id={`monthly-report-${reportKey}`}>{title}</h2><p>{hostId ? `Eventos registrados para ${report?.host_id ?? hostId} · mes natural · zona horaria UTC` : 'Reporte del mes natural · zona horaria UTC'}</p></div></div>
      <label>Mes <input type="month" value={period} onChange={(event) => setPeriod(event.target.value)} /></label>
    </div>
    <div className="monthly-report-actions">
      <button className="button-primary" onClick={() => void generate()} disabled={demoMode || generating || loading || !period}><FileText size={15} />{generating ? 'Generando…' : report ? 'Regenerar reporte' : 'Generar reporte'}</button>
      <button className="button-secondary" onClick={() => void load()} disabled={demoMode || loading || generating}><RefreshCw size={15} className={loading ? 'spin' : ''} />Recargar guardado</button>
      {report && <><button className="button-secondary" onClick={download}><Download size={15} />Descargar JSON</button><button className="button-secondary" onClick={printReport}><Printer size={15} />Imprimir / PDF</button></>}
    </div>
    {error && <p className="monthly-report-message monthly-report-message--error" role="alert">{error}</p>}
    {notice && <p className="monthly-report-message" role="status">{notice}</p>}
    {report && <div className="monthly-report-content">
      <div className="monthly-report-meta"><div><span>PERIODO</span><strong>{new Intl.DateTimeFormat('es-MX', { month: 'long', year: 'numeric', timeZone: 'UTC' }).format(new Date(`${report.period}-01T00:00:00Z`))}</strong></div><div><span>GENERADO</span><strong>{formatDate(report.generated_at)}</strong></div></div>
      <div className="metric-grid monthly-report-metrics">
        <article className="metric-card"><span className="metric-label">Eventos</span><div className="metric-value">{report.events.toLocaleString('es-MX')}</div></article>
        <article className="metric-card"><span className="metric-label">Alertas relevantes</span><div className="metric-value">{report.security_alerts.toLocaleString('es-MX')}</div></article>
        <article className="metric-card"><span className="metric-label">Eventos críticos</span><div className="metric-value">{report.critical_events.toLocaleString('es-MX')}</div></article>
        <article className="metric-card"><span className="metric-label">Hosts observados</span><div className="metric-value">{report.hosts.toLocaleString('es-MX')}</div></article>
      </div>
      <div className="monthly-report-columns">
        <article className="monthly-report-list"><h3>Tipos de evento</h3>{report.event_types.length ? report.event_types.slice(0, 8).map((item) => <div key={item.event_type}><span>{titleCase(item.event_type)}</span><strong>{item.count.toLocaleString('es-MX')}</strong></div>) : <p>Sin eventos en el periodo.</p>}</article>
        <article className="monthly-report-list"><h3>Principales reglas y escenarios</h3>{report.top_rules.length ? report.top_rules.slice(0, 8).map((item) => <div key={item.rule_name}><span>{item.rule_name}</span><strong>{item.count.toLocaleString('es-MX')}</strong></div>) : <p>No hay firmas o escenarios registrados.</p>}</article>
        <article className="monthly-report-list"><h3>IPs más observadas</h3>{report.top_ips.length ? report.top_ips.slice(0, 8).map((item) => <div key={item.ip}><code>{item.ip}</code><strong>{item.count.toLocaleString('es-MX')}</strong></div>) : <p>No se registraron IPs en el periodo.</p>}</article>
        <article className="monthly-report-list"><h3>Fuentes de datos</h3>{report.sources.length ? report.sources.map((item) => <div key={item.product}><span>{titleCase(item.product)}</span><strong>{item.events.toLocaleString('es-MX')}</strong></div>) : <p>Sin fuentes con actividad en el periodo.</p>}</article>
      </div>
      <article className="monthly-report-list monthly-report-timeline"><h3>Volumen diario</h3>{report.daily_volume.length ? <div>{report.daily_volume.map((item) => <div key={item.day}><time>{new Intl.DateTimeFormat('es-MX', { day: '2-digit', month: 'short', timeZone: 'UTC' }).format(new Date(`${item.day}T00:00:00Z`))}</time><i><b style={{ width: `${Math.max(2, item.events / Math.max(...report.daily_volume.map((day) => day.events)) * 100)}%` }} /></i><strong>{item.events.toLocaleString('es-MX')}</strong></div>)}</div> : <p>Sin actividad registrada este mes.</p>}</article>
      <article className="monthly-report-list monthly-report-events"><h3>Hallazgos recientes del periodo</h3>{report.recent_events.length ? <div className="table-scroll"><table><thead><tr><th>FECHA</th><th>EVENTO</th><th>HOST</th><th>IP</th><th>DETALLE</th></tr></thead><tbody>{report.recent_events.map((item) => <tr key={item.event_id}><td>{formatDate(item.observed_at)}</td><td>{titleCase(item.event_type)}</td><td>{item.hostname}</td><td className="mono-cell">{item.src_ip ?? '—'}</td><td>{item.rule_name ?? String(item.attributes.message ?? '—')}</td></tr>)}</tbody></table></div> : <p>Sin hallazgos para este periodo.</p>}</article>
      <p className="monthly-report-footnote">El reporte incluye eventos cuya fecha de observación está dentro del mes seleccionado. Los cambios en los datos de origen requieren regenerarlo para actualizar esta copia guardada.</p>
    </div>}
  </section>;
}
