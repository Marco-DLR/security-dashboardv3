# Hub central Yankuilotl

Servicio FastAPI que consulta agentes HTTPS dentro de Tailscale, persiste eventos en PostgreSQL y ofrece endpoints de consulta para el futuro frontend.

## Configuración

Requiere Python 3.11+ y PostgreSQL. Copia `hub.example.toml` a `/etc/yankuilotl-hub/hub.toml`, cambia los nombres Tailscale y configura secretos por entorno. Ejemplo:

```text
YANKUILOTL_DATABASE_URL=postgresql://yankuilotl:CAMBIAR@db-host/yankuilotl
YANKUILOTL_EVENT_RETENTION_DAYS=60
YANKUILOTL_TRAFFIC_RETENTION_DAYS=7
YANKUILOTL_AGENT_TOKEN_WEB_01=<token-individual-del-agente>
YANKUILOTL_AGENT_TOKEN_SENSOR_02=<token-individual-del-agente>
# Opcional: Auth-Key de ThreatFox para enriquecer eventos sin enviar observables externos.
YANKUILOTL_THREATFOX_AUTH_KEY=<auth-key>
```

El usuario y la contraseña de PostgreSQL deben provisionarse fuera del repositorio. Cada agente necesita una credencial distinta. HTTPS valida el certificado del nodo; `ca_file` puede fijar una CA específica cuando corresponda.

El hub elimina automáticamente cada 24 horas los eventos con más de 60 días (según `observed_at`, o `collected_at` cuando no tienen fecha observada) y los errores de ingesta con más de ese plazo. La primera purga corre 10 minutos después de iniciar el hub. El detalle rutinario (visitas web normales, telemetría, sesiones, `suricata_info`, logs informativos de CrowdSec y http/dns/tls de Suricata) se elimina antes, a los `YANKUILOTL_TRAFFIC_RETENTION_DAYS` días (7 por defecto); salvo http/dns/tls, su conteo diario queda en `event_rollups` y los reportes mensuales lo suman. El valor se configura con `YANKUILOTL_EVENT_RETENTION_DAYS` (1–3650; 60 por defecto) en `.env`. Los reportes mensuales guardados se conservan; generar uno después de que sus eventos hayan vencido ya no recupera esos eventos. La purga usa lotes para limitar el tamaño de cada transacción. Los eventos de tráfico detallado de Suricata (`http`, `dns` y `tls`) tienen una retención más corta: `YANKUILOTL_TRAFFIC_RETENTION_DAYS` (1–3650; 7 por defecto; si supera la retención general se aplica la general). Los agentes solo envían alertas de Suricata por defecto; estos tipos llegan únicamente mientras se habilitan en `event_types` para una investigación, y la purga diaria los elimina después de ese plazo. PostgreSQL reutiliza el espacio liberado internamente mediante VACUUM/autovacuum, pero eliminar filas no siempre reduce inmediatamente el tamaño del volumen en el sistema operativo.

En Docker Desktop, la red del host y la red del contenedor no son la misma. Para consultar nodos Tailscale, usa la capa opcional `docker-compose.tailnet.yml`: conecta un contenedor Tailscale con identidad propia al tailnet y hace que el hub use su proxy SOCKS5. Requiere una auth key creada en el panel de Tailscale, guardada solo en `.env` como `TS_AUTHKEY`, y persistencia del volumen `tailscale_state`.

Instala y ejecuta desde la raíz del repositorio:

```sh
python3 -m venv hub/venv
hub/venv/bin/pip install ./hub
YANKUILOTL_HUB_CONFIG=/etc/yankuilotl-hub/hub.toml hub/venv/bin/uvicorn yankuilotl_hub.api:app --app-dir hub --host 127.0.0.1 --port 8080
```

En despliegue, ejecuta Uvicorn detrás de un reverse proxy con TLS y autenticación de usuarios para las rutas `/api/v1/*`. La API aún no implementa usuarios/roles ni debe exponerse directamente a redes no confiables.

## API inicial

- `GET /healthz`: disponibilidad del proceso.
- `GET /api/v1/agents`: último estado, salud y cursor por agente.
- `GET /api/v1/events?after=0&limit=100`: eventos paginados; filtros opcionales `host_id`, `event_type` y `severity_lte` (para Suricata, severidad 1 es más crítica que 3).
- `GET /api/v1/reports/summary`: resumen de volumen, sensores, DNS, firewall, autenticación y coincidencias CTI. ThreatFox es opcional; si configuras su clave, el hub descarga los indicadores recientes y los cruza con los eventos locales cada seis horas.
- `GET /api/v1/reports/{seccion}/{YYYY-MM}`: carga el último reporte mensual guardado. Secciones: `general`, `authentication`, `web`, `telemetry`, `firewall`, `dns` y `threat_intel`.
- `POST /api/v1/reports/{seccion}/{YYYY-MM}`: genera o regenera y guarda el reporte mensual para esa sección y periodo. Incluye volumen, hosts, severidad, tipos de evento, reglas/escenarios, IPs, volumen diario, fuentes y eventos recientes. La interfaz permite recargar el reporte guardado, descargar el JSON o imprimirlo/guardarlo como PDF.
- `GET /api/v1/ingest-errors`: registros rechazados por el validador del contrato.

El hub persiste cada página junto con el cursor en una sola transacción PostgreSQL. Después confirma el cursor al agente; si la confirmación falla, la repetición es segura por la unicidad de `event_id`.

Para usar el proxy Tailscale del hub, inicia con los dos archivos Compose:

```sh
docker compose -f docker-compose.yml -f docker-compose.tailnet.yml up -d
```

## Limpieza de ruido histórico

El hub filtra el ruido al ingerir. Para aplicar el mismo filtro a lo ya guardado (primero sin `--apply`, que solo informa; el borrado es irreversible):

```sh
docker compose exec hub python -m yankuilotl_hub.cleanup
docker compose exec hub python -m yankuilotl_hub.cleanup --apply
```

`YANKUILOTL_IGNORE_SIGNATURE_IDS` en `.env` descarta además los SID de Suricata que sean falsos positivos en tu entorno.

## Whitelist de IP

`GET`, `POST {"network","note"}` y `DELETE ?network=` en `/api/v1/whitelist`. El hub descarta al ingerir todo evento cuya IP de origen esté en la lista; `yankuilotl_hub.cleanup` también la aplica a lo ya guardado. Rango máximo: `/16` en IPv4 y `/32` en IPv6.
