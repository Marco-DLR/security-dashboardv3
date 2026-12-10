import { Server } from 'lucide-react';
import { useState } from 'react';
import { MonthlyReport } from './MonthlyReport';
import type { AgentHealth } from '../types';

export function HostMonthlyReport({ sectionId, sectionTitle, hosts, demoMode = false }: {
  sectionId: string;
  sectionTitle: string;
  hosts: AgentHealth[];
  demoMode?: boolean;
}) {
  const [selectedHost, setSelectedHost] = useState(hosts[0]?.agent_id ?? '');

  return <section className="host-report-section">
    <div className="host-report-heading">
      <div><span className="section-kicker"><Server size={14} /> POR SERVIDOR</span><h2>{sectionTitle}</h2><p>Elige un host para crear, recargar o descargar su reporte mensual.</p></div>
      {hosts.length > 0 && <label>Servidor<select value={selectedHost} onChange={(event) => setSelectedHost(event.target.value)} disabled={demoMode}>{hosts.map((host) => <option value={host.agent_id} key={host.agent_id}>{host.agent_id}</option>)}</select></label>}
    </div>
    {selectedHost ? <MonthlyReport key={`${sectionId}-${selectedHost}`} sectionId={sectionId} hostId={selectedHost} title={`Reporte mensual · ${sectionTitle} · ${selectedHost}`} demoMode={demoMode} /> : <div className="panel host-report-empty"><Server size={19} /><strong>No hay servidores registrados</strong><span>Conecta un agente para habilitar reportes mensuales individuales de esta sección.</span></div>}
  </section>;
}
