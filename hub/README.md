# Hub central Yankuilotl

Servicio FastAPI que consulta agentes HTTPS dentro de Tailscale, persiste eventos en PostgreSQL y ofrece endpoints de consulta para el futuro frontend.

## Configuración

Requiere Python 3.11+ y PostgreSQL. Copia `hub.example.toml` a `/etc/yankuilotl-hub/hub.toml`, cambia los nombres Tailscale y configura secretos por entorno. Ejemplo:

```text
YANKUILOTL_DATABASE_URL=postgresql://yankuilotl:CAMBIAR@db-host/yankuilotl
YANKUILOTL_AGENT_TOKEN_WEB_01=<token-individual-del-agente>
YANKUILOTL_AGENT_TOKEN_SENSOR_02=<token-individual-del-agente>
```

El usuario y la contraseña de PostgreSQL deben provisionarse fuera del repositorio. Cada agente necesita una credencial distinta. HTTPS valida el certificado del nodo; `ca_file` puede fijar una CA específica cuando corresponda.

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
- `GET /api/v1/reports/summary`: resumen de volumen y sensores, con los tres eventos P1 más recientes. Efectividad de bouncers y correlación de autenticación quedan pendientes de esas fuentes.
- `GET /api/v1/ingest-errors`: registros rechazados por el validador del contrato.

El hub persiste cada página junto con el cursor en una sola transacción PostgreSQL. Después confirma el cursor al agente; si la confirmación falla, la repetición es segura por la unicidad de `event_id`.

Para usar el proxy Tailscale del hub, inicia con los dos archivos Compose:

```sh
docker compose -f docker-compose.yml -f docker-compose.tailnet.yml up -d
```
