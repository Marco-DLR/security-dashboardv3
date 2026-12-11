import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, CircleDashed, Download, FileText, RefreshCw } from 'lucide-react';
import { api } from '../api';
import { downloadReportPdf } from './reportPdf';
import type { MonthlyReport as MonthlyReportData } from '../types';

const MONTHS_AVAILABLE = 24;

function monthKey(date: Date) {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}`;
}

function recentMonths() {
  const now = new Date();
  return Array.from({ length: MONTHS_AVAILABLE }, (_, index) => monthKey(new Date(now.getFullYear(), now.getMonth() - index, 1)));
}

function monthLabel(period: string) {
  const label = new Intl.DateTimeFormat('es-MX', { month: 'long', year: 'numeric', timeZone: 'UTC' }).format(new Date(`${period}-01T00:00:00Z`));
  return label.charAt(0).toUpperCase() + label.slice(1);
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—';
}

function titleCase(value: string) {
  return value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

/**
 * Reporte mensual de una sección. Un solo panel: el alcance (todos los servidores o uno)
 * y el mes se eligen arriba; el reporte guardado se busca solo al cambiar cualquiera de los dos.
 */
export function MonthlyReport({ sectionId, sectionTitle, hosts, lockedHostId = '', demoMode = false }: {
  sectionId: string;
  sectionTitle: string;
  hosts: string[];
  lockedHostId?: string;
  demoMode?: boolean;
}) {
  const panelRef = useRef<HTMLElement>(null);
  const months = useMemo(recentMonths, []);
  const [scope, setScope] = useState(lockedHostId);
  const [period, setPeriod] = useState(months[0]);
  const [report, setReport] = useState<MonthlyReportData | null>(null);
  const [savedPeriods, setSavedPeriods] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [confirmRegenerate, setConfirmRegenerate] = useState(false);
  const [error, setError] = useState('');
  const [justGenerated, setJustGenerated] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState('');

  useEffect(() => { setScope(lockedHostId); }, [lockedHostId]);

  const hostId = scope || undefined;
  const scopeLabel = hostId ?? 'todos los servidores';
  const reportKey = hostId ? `host-${hostId}-${sectionId}` : sectionId;
  const periodIndex = months.indexOf(period);

  const load = useCallback(async (signal?: AbortSignal) => {
    setError('');
    setJustGenerated(false);
    setConfirmRegenerate(false);
    if (demoMode) {
      setReport(null);
      return;
    }
    setLoading(true);
    try {
      const [saved, periods] = await Promise.all([
        hostId ? api.hostMonthlyReport(hostId, period, signal, sectionId) : api.monthlyReport(sectionId, period, signal),
        api.savedReportPeriods(sectionId, hostId, signal).catch(() => null),
      ]);
      setReport(saved);
      if (periods) setSavedPeriods(new Set(periods.periods.map((item) => item.period)));
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === 'AbortError') return;
      setReport(null);
      setError(cause instanceof Error ? cause.message : 'No se pudo cargar el reporte.');
    } finally {
      if (!signal?.aborted) setLoading(false);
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
    setConfirmRegenerate(false);
    try {
      const created = hostId ? await api.generateHostMonthlyReport(hostId, period, sectionId) : await api.generateMonthlyReport(sectionId, period);
      setReport(created);
      setSavedPeriods((current) => new Set(current).add(period));
      setJustGenerated(true);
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
    anchor.download = `yankuilotl-${reportKey}-${period}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  async function exportPdf() {
    const panel = panelRef.current;
    if (!panel || !report) return;
    setExporting(true);
    setExportError('');
    try {
      await downloadReportPdf(panel, `yankuilotl-${reportKey}-${report.period}.pdf`);
    } catch (cause) {
      setExportError(cause instanceof Error ? `No se pudo crear el PDF: ${cause.message}` : 'No se pudo crear el PDF.');
    } finally {
      setExporting(false);
    }
  }

  let status: JSX.Element;
  if (demoMode) {
    status = <div className="report-status"><CircleDashed size={17} /><div><strong>Vista de demostración</strong><span>Los servidores son ficticios; los reportes no se consultan ni se guardan.</span></div></div>;
  } else if (loading) {
    status = <div className="report-status" role="status"><RefreshCw size={17} className="spin" /><div><strong>Buscando el reporte de {monthLabel(period).toLowerCase()}…</strong></div></div>;
  } else if (error) {
    status = <div className="report-status report-status--error" role="alert"><AlertTriangle size={17} /><div><strong>{error}</strong><span>Revisa la conexión con el hub e inténtalo de nuevo.</span></div><div className="report-status-actions"><button className="button-secondary" onClick={() => void load()}><RefreshCw size={15} />Reintentar</button></div></div>;
  } else if (!report) {
    status = <div className="report-status" role="status"><CircleDashed size={17} /><div><strong>Aún no hay reporte de {monthLabel(period).toLowerCase()} para {scopeLabel}.</strong><span>Se calcula con los eventos guardados de ese mes y queda disponible para descargarlo después.</span></div><div className="report-status-actions"><button className="button-primary" onClick={() => void generate()} disabled={generating}><FileText size={15} />{generating ? 'Generando…' : 'Generar reporte'}</button></div></div>;
  } else {
    status = <div className="report-status report-status--ready" role="status"><CheckCircle2 size={17} /><div><strong>{justGenerated ? 'Reporte generado' : 'Reporte listo'} · {monthLabel(report.period)}</strong><span>Generado el {formatDate(report.generated_at)} · {scopeLabel}</span>{exportError && <span className="report-status-error" role="alert">{exportError}</span>}</div>
      <div className="report-status-actions">
        <button className="button-primary" onClick={() => void exportPdf()} disabled={exporting || generating}><Download size={15} />{exporting ? 'Creando PDF…' : 'Descargar PDF'}</button>
        <button className="button-secondary" onClick={download}><Download size={15} />JSON</button>
        {confirmRegenerate
          ? <span className="report-confirm"><span>¿Reemplazar el reporte guardado?</span><button className="button-secondary" onClick={() => void generate()} disabled={generating}>{generating ? 'Generando…' : 'Sí, regenerar'}</button><button className="link-button" onClick={() => setConfirmRegenerate(false)}>Cancelar</button></span>
          : <button className="link-button" onClick={() => setConfirmRegenerate(true)}><RefreshCw size={14} />Regenerar</button>}
      </div>
    </div>;
  }

  return <section ref={panelRef} className="monthly-report-panel panel" data-monthly-report={reportKey} aria-labelledby={`monthly-report-${reportKey}`}>
    <div className="monthly-report-print-brand" aria-hidden="true"><img src="/yankuilotl-mark.png" alt="" /><div><strong>YANKUILOTL SOC</strong><span>Centro de monitoreo de seguridad</span></div><span className="monthly-report-print-kind">REPORTE MENSUAL</span></div>
    <div className="monthly-report-heading"><div><span className="report-icon"><FileText size={18} /></span><div><h2 id={`monthly-report-${reportKey}`}>Reporte mensual</h2><p><span className="print-only">{sectionTitle} · {hostId ?? 'Todos los servidores'} · </span>Mes natural en horario UTC</p></div></div></div>
    <div className="monthly-report-controls">
      <label className="report-field">Alcance
        <select value={scope} onChange={(event) => setScope(event.target.value)} disabled={demoMode || Boolean(lockedHostId) || generating}>
          <option value="">Todos los servidores</option>
          {(lockedHostId && !hosts.includes(lockedHostId) ? [lockedHostId, ...hosts] : hosts).map((host) => <option value={host} key={host}>{host}</option>)}
        </select>
        {lockedHostId && <small>Fijado por el filtro de host de la barra superior.</small>}
      </label>
      <div className="report-field">Mes
        <div className="month-stepper">
          <button className="icon-step" onClick={() => setPeriod(months[periodIndex + 1])} disabled={periodIndex >= months.length - 1 || generating} aria-label="Mes anterior"><ChevronLeft size={16} /></button>
          <select value={period} onChange={(event) => setPeriod(event.target.value)} disabled={generating} aria-label="Mes del reporte">
            {months.map((month) => <option value={month} key={month}>{monthLabel(month)}{savedPeriods.has(month) ? '  ✓ guardado' : ''}</option>)}
          </select>
          <button className="icon-step" onClick={() => setPeriod(months[periodIndex - 1])} disabled={periodIndex <= 0 || generating} aria-label="Mes siguiente"><ChevronRight size={16} /></button>
        </div>
      </div>
    </div>
    {status}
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
