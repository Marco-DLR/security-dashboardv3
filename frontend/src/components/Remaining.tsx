import { useSyncExternalStore } from 'react';

// Un solo reloj para todas las cuentas regresivas de la página.
let now = Date.now();
let timer: number | undefined;
const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (timer === undefined) now = Date.now();
  timer ??= window.setInterval(() => { now = Date.now(); listeners.forEach((notify) => notify()); }, 1000);
  return () => {
    listeners.delete(listener);
    if (!listeners.size) { window.clearInterval(timer); timer = undefined; }
  };
}

function formatRemaining(milliseconds: number) {
  const total = Math.floor(milliseconds / 1000);
  const days = Math.floor(total / 86400);
  const hours = Math.floor(total % 86400 / 3600);
  const minutes = Math.floor(total % 3600 / 60);
  if (days) return `${days} d ${hours} h ${minutes} min`;
  if (hours) return `${hours} h ${minutes} min ${total % 60} s`;
  return minutes ? `${minutes} min ${total % 60} s` : `${total} s`;
}

/** Tiempo que falta para expiresAt. clockOffset corrige la diferencia entre el reloj del hub y el del navegador. */
export function Remaining({ expiresAt, clockOffset = 0 }: { expiresAt: string; clockOffset?: number }) {
  const current = useSyncExternalStore(subscribe, () => now);
  const left = new Date(expiresAt).getTime() - (current + clockOffset);
  return left > 0 ? <strong className="remaining-active">{formatRemaining(left)}</strong> : <span className="muted-value">Vencida</span>;
}
