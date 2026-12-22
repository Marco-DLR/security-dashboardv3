import { AlertTriangle, ListX, Plus, ShieldOff, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api } from '../api';
import type { WhitelistEntry } from '../types';

const formatDate = new Intl.DateTimeFormat('es-MX', { dateStyle: 'medium', timeStyle: 'short' });

export function Whitelist() {
  const [entries, setEntries] = useState<WhitelistEntry[] | null>(null);
  const [network, setNetwork] = useState('');
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      setEntries((await api.whitelist(signal)).entries);
      setError('');
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === 'AbortError') return;
      setError(cause instanceof Error ? cause.message : 'No se pudo cargar la whitelist.');
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const change = async (action: () => Promise<unknown>) => {
    setSaving(true);
    try {
      await action();
      await load();
      return true;
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'No se pudo guardar el cambio.');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const add = async (event: FormEvent) => {
    event.preventDefault();
    if (await change(() => api.addToWhitelist(network.trim(), note.trim()))) {
      setNetwork('');
      setNote('');
    }
  };

  return <div className="page-stack">
    <section className="welcome-row"><div><h1>Whitelist</h1><p>Los eventos nuevos que se originen en estas IP se descartan y no se guardan en la base de datos.</p></div><div className="range-chip"><ListX size={15} /><span>{entries?.length ?? 0} en la lista</span></div></section>
    <section className="panel events-panel">
      <form className="filter-bar" onSubmit={(event) => void add(event)}>
        <label className="search-field"><span className="sr-only">IP o rango</span><input value={network} onChange={(event) => setNetwork(event.target.value)} placeholder="IP o rango, ej. 203.0.113.10 o 203.0.113.0/24" maxLength={64} required /></label>
        <label className="search-field"><span className="sr-only">Motivo</span><input value={note} onChange={(event) => setNote(event.target.value)} placeholder="Motivo, ej. Oficina o monitoreo externo" maxLength={200} /></label>
        <button className="button-primary whitelist-add" type="submit" disabled={saving || !network.trim()}><Plus size={15} />Agregar</button>
      </form>
      {error && <div className="whitelist-message whitelist-message--error" role="alert"><AlertTriangle size={15} /><span>{error}</span></div>}
      <div className="whitelist-message"><ShieldOff size={15} /><span>Se ignora todo lo que venga de estas IP, incluidos ataques e inicios de sesión. Agrega solo direcciones de confianza.</span></div>
      {entries === null ? <div className="empty-table" role="status"><span>{error ? 'La lista no está disponible.' : 'Cargando la lista…'}</span></div>
        : entries.length === 0 ? <div className="empty-table" role="status"><ListX size={20} /><strong>La whitelist está vacía</strong><span>Agrega una IP o un rango para dejar de guardar sus eventos.</span></div>
          : <div className="table-scroll"><table><thead><tr><th>IP O RANGO</th><th>MOTIVO</th><th>AGREGADA</th><th>EVENTOS DESCARTADOS</th><th>ÚLTIMO DESCARTE</th><th><span className="sr-only">Acciones</span></th></tr></thead><tbody>
            {entries.map((entry) => <tr key={entry.network}><td className="mono-cell">{entry.network}</td><td>{entry.note || <span className="muted-value">—</span>}</td><td>{formatDate.format(new Date(entry.created_at))}</td><td>{entry.discarded_events.toLocaleString('es-MX')}</td><td>{entry.last_discarded_at ? formatDate.format(new Date(entry.last_discarded_at)) : '—'}</td><td><button className="icon-button" aria-label={`Quitar ${entry.network} de la whitelist`} title="Quitar" disabled={saving} onClick={() => void change(() => api.removeFromWhitelist(entry.network))}><Trash2 size={16} /></button></td></tr>)}
          </tbody></table></div>}
      <div className="panel-footnote"><span>Al quitar una IP, sus eventos nuevos se vuelven a guardar. Los ya descartados no se recuperan.</span></div>
    </section>
  </div>;
}
