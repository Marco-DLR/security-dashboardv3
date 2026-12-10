import { Gauge, Globe2, KeyRound, Network, Radar, ShieldCheck, type LucideIcon } from 'lucide-react';
import type { SourcePage } from '../types';

export type PlannedSource = {
  id: SourcePage;
  title: string;
  menuLabel: string;
  icon: LucideIcon;
  description: string;
  signals: string[];
  reportImpact: string;
  metrics: string[];
  collectorIds?: string[];
  implementationAvailable?: boolean;
};

export const plannedSources: PlannedSource[] = [
  {
    id: 'authentication',
    title: 'Autenticación y sistema',
    menuLabel: 'Auth y sistema',
    icon: KeyRound,
    description: 'Registros de acceso, elevación de privilegios y errores de los servicios del host.',
    signals: ['Inicios de sesión aceptados y fallidos', 'Uso de sudo y cambios de privilegios', 'Errores de autenticación y del sistema'],
    reportImpact: 'Relacionar las IPs de las alertas de red con intentos de acceso reales en cada servidor.',
    metrics: ['Fallos de autenticación', 'Escalaciones con sudo', 'Errores de servicio'],
    collectorIds: ['linux-auth', 'linux-syslog'],
    implementationAvailable: true,
  },
  {
    id: 'web',
    title: 'Proxy y servidor web',
    menuLabel: 'Proxy web',
    icon: Globe2,
    description: 'Solicitudes y errores HTTP del proxy Nginx y eventos de su integración con CrowdSec.',
    signals: ['Logs de acceso y error de Nginx', 'Respuestas HTTP 401, 403, 404 y 5xx', 'Rutas, user-agents y eventos del bouncer Nginx'],
    reportImpact: 'Mostrar qué servicio y rutas reciben los intentos, y correlacionarlos con alertas de red.',
    metrics: ['Respuestas por código HTTP', 'Rutas más solicitadas', 'IPs y user-agents frecuentes'],
    collectorIds: ['web-access', 'web-error'],
    implementationAvailable: true,
  },
  {
    id: 'telemetry',
    title: 'Telemetría de hosts',
    menuLabel: 'Telemetría',
    icon: Gauge,
    description: 'Uso de recursos y disponibilidad de los servicios y sensores de cada servidor.',
    signals: ['CPU, memoria, disco y red', 'Estado de servicios y recolectores', 'Retrasos y descartes reportados por sensores'],
    reportImpact: 'Distinguir un incidente de seguridad de una caída, saturación o pérdida de datos del sensor.',
    metrics: ['Disponibilidad por host', 'Uso de recursos', 'Salud y retraso de ingesta'],
    collectorIds: ['host-telemetry'],
    implementationAvailable: true,
  },
  {
    id: 'firewall',
    title: 'Firewall y bouncers',
    menuLabel: 'Firewall',
    icon: ShieldCheck,
    description: 'Motor y decisiones de CrowdSec, archivos de configuración, actividad de bouncers, reglas UFW y bloqueos observados en Nginx.',
    signals: ['Log principal y alertas JSON de CrowdSec', 'Metadatos de config.yaml, acquis.yaml, colecciones, parsers y datos', 'Reglas UFW, firewall bouncer y bloqueos observados en Nginx'],
    reportImpact: 'Separar las decisiones generadas por CrowdSec de la evidencia de aplicación en el servicio Nginx y en el firewall.',
    metrics: ['Reglas UFW por host, acción, protocolo, puerto y dirección', 'Decisiones activas, vencidas y sin expiración conocida', 'Errores del motor y cambios del bouncer', 'Inventario y cambios en archivos CrowdSec'],
    collectorIds: ['crowdsec-alerts', 'crowdsec-main-log', 'crowdsec-config', 'crowdsec-acquis-config', 'crowdsec-collections', 'crowdsec-parsers', 'crowdsec-data', 'crowdsec-firewall-bouncer', 'nginx-bouncer', 'ufw-rules'],
    implementationAvailable: true,
  },
  {
    id: 'dns',
    title: 'Consultas DNS',
    menuLabel: 'DNS',
    icon: Network,
    description: 'Dominios consultados por los hosts y la respuesta entregada por el resolvedor.',
    signals: ['Dominio consultado y host de origen', 'Tipo y respuesta DNS', 'Frecuencia de consultas'],
    reportImpact: 'Dar contexto al tráfico interno y ayudar a identificar consultas fuera del patrón esperado.',
    metrics: ['Dominios más consultados', 'Consultas por host', 'Respuestas y errores DNS'],
    collectorIds: ['dnsmasq-queries'],
    implementationAvailable: true,
  },
  {
    id: 'threat_intel',
    title: 'Inteligencia de amenazas',
    menuLabel: 'Inteligencia de amenazas',
    icon: Radar,
    description: 'Cruce local de IPs y dominios observados con indicadores recientes de campañas maliciosas.',
    signals: ['IPs y dominios de red, DNS y web', 'IOCs publicados recientemente por ThreatFox', 'País y ASN cuando CrowdSec ya los aporta'],
    reportImpact: 'Resaltar eventos y hosts que coinciden con indicadores de amenaza para priorizar su revisión.',
    metrics: ['Indicadores CTI y coincidencias', 'Eventos y hosts afectados', 'País, ASN, malware y confianza reportada'],
    collectorIds: [],
    implementationAvailable: true,
  },
];

export const plannedSourcesById = Object.fromEntries(plannedSources.map((source) => [source.id, source])) as Record<SourcePage, PlannedSource>;
