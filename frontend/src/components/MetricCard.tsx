import type { ReactNode } from 'react';

export function MetricCard({ label, value, detail, icon, tone = 'mint' }: {
  label: string; value: string | number; detail: string; icon: ReactNode; tone?: 'mint' | 'blue' | 'amber' | 'rose';
}) {
  return <article className="metric-card">
    <div className="metric-top"><span className="metric-label">{label}</span><span className={`metric-icon metric-icon--${tone}`}>{icon}</span></div>
    <div className="metric-value">{value}</div>
    <div className="metric-detail">{detail}</div>
  </article>;
}
