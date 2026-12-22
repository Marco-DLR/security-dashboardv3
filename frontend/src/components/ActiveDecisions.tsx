import { AlertTriangle, Search, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../api';
import type { ActiveDecision } from '../types';
import { Remaining } from './Remaining';

const actionLabels: Record<string, string> = { ban: 'Baneo', captcha: 'Captcha', throttle: 'Límite de tráfico' };
const dateFormat = new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' });

export function decisionLabel(type: string) {
  return actionLabels[type] ?? type;
}

export function ActiveDecisions({ hostId, refreshSignal, onTotal }: { hostId: string; refreshSignal: unknown; onTotal: (total: number | null) => void }) {
  const [data, setData] = useState<{ decisions: ActiveDecision[]; total: number; clockOffset: number } | null>(null);
  const [query, setQuery] = useState('');
  const [error, setError] = useState('');

  useEffect(() => { setData(null); setError(''); onTotal(null); }, [hostId, onTotal]);

  useEffect(() => {
    const controller = new AbortController();
    api.activeDecisions(hostId || undefined, controller.signal).then((response) => {
      if (controller.signal.aborted) return;
      setData({ decisions: response.decisions, total: response.total, clockOffset: new Date(response.server_time).getTime() - Date.now() });
      onTotal(response.total);
      setError('');
    }).catch((cause: unknown) => {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'No se pudieron cargar las decisiones.');
    });
    return () => controller.abort();
  }, [hostId, onTotal, refreshSignal]);

  const text = query.trim().toLocaleLowerCase();
  const filtered = (data?.decisions ?? []).filter((item) => !text || [item.target, item.scenario, item.country, item.as_name, item.hostname].join(' ').toLocaleLowerCase().includes(text));

  return <>
    <div className="filter-bar"><label className="search-field"><Search size={16} /><span className="sr-only">Buscar decisiones activas</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Buscar IP, motivo, país o servidor" /></label></div>
    {error && <div className="whitelist-message whitelist-message--error" role="alert"><AlertTriangle size={15} /><span>{error}</span></div>}
    {data === null ? <div className="empty-table" role="status"><span>{error ? 'Las decisiones no están disponibles.' : 'Cargando decisiones…'}</span></div>
      : filtered.length === 0 ? <div className="empty-table" role="status"><ShieldCheck size={20} /><strong>{data.decisions.length ? 'No hay resultados' : 'No hay decisiones activas'}</strong><span>{data.decisions.length ? 'Prueba con otra búsqueda.' : 'Ninguna alerta recibida tiene un bloqueo vigente. Cada servidor debe tener instalada la exportación de alertas de CrowdSec.'}</span></div>
        : <div className="table-scroll"><table><thead><tr><th>IP / OBJETIVO</th><th>ACCIÓN</th><th>TIEMPO RESTANTE</th><th>MOTIVO</th><th>ORIGEN</th><th>HOST</th><th>DESDE</th><th>VENCE</th></tr></thead><tbody>
          {filtered.map((item) => <tr key={`${item.host_id}|${item.target}|${item.type}`}>
            <td className="mono-cell">{item.target}</td>
            <td><span className="event-type event-type--alert"><i />{decisionLabel(item.type)}</span></td>
            <td className="remaining-cell"><Remaining expiresAt={item.expires_at} clockOffset={data.clockOffset} /></td>
            <td className="rule-cell">{item.scenario || 'Sin escenario'}{item.alerts > 1 && <small>{item.alerts} alertas con bloqueo vigente</small>}</td>
            <td>{[item.country, item.as_name].filter(Boolean).join(' · ') || '—'}</td>
            <td>{item.hostname}</td>
            <td>{item.observed_at ? dateFormat.format(new Date(item.observed_at)) : '—'}</td>
            <td>{dateFormat.format(new Date(item.expires_at))}</td>
          </tr>)}
        </tbody></table></div>}
    <div className="panel-footnote"><span>{data && data.total > data.decisions.length ? `Se muestran ${data.decisions.length} de ${data.total}. ` : ''}Calculado con el vencimiento de cada alerta. Un bloqueo que quites a mano en CrowdSec seguirá aquí hasta su hora original.</span></div>
  </>;
}
