# Yankuilotl Security Platform

Plataforma en desarrollo para centralizar eventos de seguridad de servidores Linux. Cada host ejecuta un agente Python persistente bajo `systemd`; el hub consulta los agentes por HTTPS a través de Tailscale, guarda los eventos en PostgreSQL y los presenta en una interfaz React.

> **Estado:** plataforma en migración desde Streamlit. El agente incluye recolectores para Suricata, CrowdSec, logs Linux de autenticación/sistema y proxy web Nginx/Apache más formatos JSON de Caddy/Traefik; deben habilitarse por host. Firewall, DNS, telemetría y CTI siguen pendientes. La API aún no incorpora cuentas ni roles de usuario.

## Arquitectura

```text
Suricata / CrowdSec / auth.log / syslog / Nginx / Apache / Caddy / Traefik
        │ logs locales
        ▼
Agente Python + systemd ── HTTPS / Tailscale ──► Hub FastAPI ──► PostgreSQL
                                                       ▲
                                                       │ /api
                                                 React + Nginx
```

- `agent/`: lector local de fuentes, cola SQLite persistente y API HTTPS autenticada.
- `hub/`: API FastAPI, consulta periódica de agentes, persistencia y resúmenes.
- `frontend/`: interfaz React/TypeScript servida por Nginx.
- `docker-compose.yml`: hub, PostgreSQL y frontend para el servidor central.
- `docker-compose.tailnet.yml`: capa opcional para conectar el contenedor del hub al tailnet con un proxy SOCKS5 de Tailscale.
- `dashboard.py` y `parsers/`: dashboard Streamlit anterior, conservado durante la transición.
- `docs/`: arquitectura, plan, contratos JSON y alta de un agente.

## Requisitos

En el servidor central:

- Docker Engine con Docker Compose v2 (o Docker Desktop para una prueba local).
- Git.
- Acceso a la red Tailscale donde están los servidores que ejecutarán agentes, si se va a hacer el alta real.

En cada servidor agente:

- Linux con `systemd` y Python 3.11 o posterior.
- Tailscale instalado y conectado al tailnet.
- Acceso de lectura del servicio a los logs configurados.
- Certificado TLS del nombre DNS de Tailscale del host.

## Despliegue de prueba en el servidor central

Los comandos de esta sección sirven en Linux/macOS desde la raíz del repositorio. En Windows PowerShell, usa el comando alternativo donde se indica.

### 1. Obtener el código y preparar secretos

Clona el repositorio (cuando ya esté publicado) y entra en su carpeta:

```sh
git clone <URL_DEL_REPOSITORIO>
cd <CARPETA_DEL_REPOSITORIO>
cp .env.example .env
```

En PowerShell, el último comando es:

```powershell
Copy-Item .env.example .env
```

Edita `.env` y sustituye `POSTGRES_PASSWORD` por una contraseña aleatoria y privada. Actualiza también la contraseña dentro de `YANKUILOTL_DATABASE_URL`; ambos valores deben coincidir. Usa una contraseña URL-safe (`A-Z`, `a-z`, números, `_` y `-`) o codifica caracteres reservados como `%40` para `@` y `%3A` para `:`.

La retención automática inicial es de **60 días** (`YANKUILOTL_EVENT_RETENTION_DAYS`). El hub elimina eventos y errores de ingesta vencidos diariamente; los reportes mensuales guardados se conservan. Consulta [la documentación del hub](hub/README.md) para más detalles.

Genera secretos aleatorios en la máquina, sin pegarlos en Git ni en el README:

```sh
python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
```

El perfil inicial usa `hub/hub.local.example.toml`, que no registra agentes. Por eso no necesita todavía los tokens de agente del `.env.example`. Conserva `.env` únicamente en el servidor y limita su lectura al administrador.

### 2. Levantar los servicios

```sh
docker compose up --build -d
docker compose ps
```

Abre la interfaz desde el mismo servidor en <http://127.0.0.1:8088>. El puerto está enlazado a loopback deliberadamente. Comprueba la disponibilidad del hub con:

```sh
curl http://127.0.0.1:8088/healthz
curl http://127.0.0.1:8088/readyz
```

`/healthz` verifica el proceso y `/readyz` verifica además la conexión con PostgreSQL. El frontend consulta la API del hub mediante `/api/`.

Comandos útiles:

```sh
docker compose logs -f hub
docker compose logs -f web
docker compose restart hub
docker compose stop
docker compose start
docker compose down
```

`docker compose down` conserva el volumen de PostgreSQL. **No uses `docker compose down -v`** salvo que quieras borrar intencionalmente la base de datos persistente.

### 3. Conectar el hub a Tailscale

Para probar agentes reales, el proceso dentro del contenedor necesita conectividad al tailnet. En Docker Desktop o en un servidor cuya red de contenedores no comparte Tailscale, activa el sidecar Tailscale:

1. Crea una auth key desde la consola de administración de Tailscale, con los permisos y vencimiento adecuados.
2. Guarda su valor únicamente como `TS_AUTHKEY` en el `.env` del servidor central.
3. En `.env`, cambia `YANKUILOTL_HUB_CONFIG_FILE` a `./hub/hub.staging.toml` (o a tu propia copia protegida de `hub/hub.example.toml`).
4. Copia `hub/hub.staging.example.toml` a `hub/hub.staging.toml` y ajusta el nombre DNS de Tailscale y el ID del agente.
5. Define en `.env` `YANKUILOTL_AGENT_TOKEN_STAGING` con un secreto aleatorio de 32 caracteres o más. Ese valor debe coincidir con `YANKUILOTL_AGENT_TOKEN` en el host agente.
6. Inicia o actualiza el perfil:

```sh
docker compose -f docker-compose.yml -f docker-compose.tailnet.yml up --build -d
```

La primera ejecución registra un nodo Tailscale llamado `yankuilotl-hub` y conserva su estado en el volumen `tailscale_state`. Configura una ACL en Tailscale y el firewall del agente para permitir desde ese nodo únicamente TCP `9081`. No borres los volúmenes al actualizar: el estado de Tailscale evita registrar un nodo nuevo cada vez.

### Consultas DNS

La sección DNS actualmente ingiere logs de `dnsmasq` desde syslog. En cada host, habilita `log-queries` en la configuración de dnsmasq, verifica que las consultas aparezcan en `/var/log/syslog` y activa la fuente `dnsmasq-queries` del archivo `agent.toml`. En distribuciones que usan `/var/log/daemon.log`, ajusta `path`. El agente procesa consultas, respuestas/caché y errores como NXDOMAIN/SERVFAIL; las consultas muestran la IP del cliente cuando dnsmasq la registra.

### Inteligencia de amenazas

La sección cruza eventos e indicadores localmente con el conjunto de IOCs recientes de ThreatFox. Para activarla, solicita una Auth-Key en el [portal de abuso.ch](https://auth.abuse.ch/) y colócala en `.env` como `YANKUILOTL_THREATFOX_AUTH_KEY`; el hub descarga indicadores de los últimos 7 días y los actualiza cada 6 horas. No envía las IPs ni dominios observados por tu red a ThreatFox. Si no se define la clave, la vista muestra el estado pendiente. La primera versión compara IPs, dominios DNS y nombres de host web; también resume el país y ASN ya reportados por CrowdSec. Una fuente GeoIP local podrá ampliar estos datos a los eventos que todavía no incluyen ubicación o ASN.

Si el servidor central ya ejecuta Tailscale y sus contenedores alcanzan directamente a los agentes por MagicDNS, puedes usar el Compose base y no configurar la auth key del sidecar. Verifica primero la conectividad desde el contenedor `hub`.

## Instalación de un agente Linux

El despliegue del agente se hace desde una copia del repositorio en cada servidor agente. Esta primera versión no usa SSH ni incluye un instalador remoto; transfiere el código con el mecanismo de administración que ya utilices o clona el repositorio.

### 1. Configurar el host

En el servidor Linux, desde la raíz del repositorio:

```sh
cp agent/agent.staging.example.toml agent/agent.staging.toml
cp agent/agent.env.example agent/agent.env
```

Edita `agent/agent.staging.toml`:

- Asigna un `agent_id` único.
- Confirma las rutas reales de `eve.json`, CrowdSec, `auth.log`/`syslog` y logs `access.log`/`error.log` del proxy. El agente necesita permiso de lectura sobre cada archivo.
- Confirma que `tls_cert` y `tls_key` señalan los archivos que instalará el script.
- Revisa el hostname anunciado y el puerto TCP (por defecto `9081`).

Edita `agent/agent.env` y define un token aleatorio individual como `YANKUILOTL_AGENT_TOKEN`. Usa el mismo token para la variable configurada en el hub. El archivo de entorno y el TOML local están excluidos de Git.

Obtén un certificado válido para el nombre DNS Tailscale de este servidor, por ejemplo con `tailscale cert <nombre-del-host>`, y copia el certificado y la clave a `agent/agent.crt` y `agent/agent.key`. Protege la clave privada y no la subas al repositorio. El certificado debe ser confiable para el contenedor hub; los certificados emitidos por Tailscale usan su CA pública.

### 2. Instalar y activar `systemd`

En Debian/Ubuntu, el grupo `adm` suele permitir leer logs del sistema. Comprueba permisos y usa solo los grupos necesarios:

```sh
sudo bash ./agent/install-systemd.sh \
  ./agent/agent.staging.toml \
  ./agent/agent.env \
  ./agent/agent.crt \
  ./agent/agent.key \
  adm
```

Omite `adm` si no existe en la distribución o no hace falta. El instalador crea el usuario restringido `yankuilotl-agent`, instala el programa bajo `/opt/yankuilotl-agent`, protege configuración, token y clave TLS en `/etc/yankuilotl-agent`, y habilita el servicio.

Verifica el servicio:

```sh
sudo systemctl status yankuilotl-agent.service
sudo journalctl -u yankuilotl-agent.service -n 100 --no-pager
sudo systemctl restart yankuilotl-agent.service
```

Limita TCP `9081` mediante ACL de Tailscale y firewall del host. El agente exige HTTPS y token para sus rutas de datos. El endpoint `/healthz` es público y solo informa disponibilidad.

### 3. Registrar el agente en el hub

En el servidor central, crea una copia de la configuración de ejemplo y añade una sección por cada host:

```toml
[hub]
poll_interval_seconds = 5
request_timeout_seconds = 10

[agents.StagingYankuilotlMV]
base_url = "https://sstg.tail5cb3d8.ts.net:9081"
token_env = "YANKUILOTL_AGENT_TOKEN_STAGING"
```

El `agent_id` entre corchetes debe coincidir con el `agent_id` del agente. Añade la variable `YANKUILOTL_AGENT_TOKEN_STAGING` a `.env` usando el mismo secreto del archivo del agente. Actualiza `YANKUILOTL_HUB_CONFIG_FILE` para apuntar a esta configuración y reinicia el hub:

```sh
docker compose up -d --force-recreate hub
docker compose logs -f hub
```

Consulta `http://127.0.0.1:8088/api/v1/agents` para revisar el estado del agente y `http://127.0.0.1:8088/api/v1/events` para los eventos almacenados. La guía específica del nodo piloto está en [docs/onboard-staging-agent.md](docs/onboard-staging-agent.md).

## Copias de seguridad y actualizaciones

Haz una copia de PostgreSQL antes de actualizar. En Linux/macOS, carga las variables locales y genera un dump con fecha:

```sh
set -a
. ./.env
set +a
backup="yankuilotl-$(date +%Y%m%d-%H%M%S).sql"
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$backup"
```

Guarda el archivo de copia en una ubicación segura fuera del repositorio. La restauración siguiente elimina y recrea la base configurada, así que úsala solo cuando ese reemplazo sea intencional:

```sh
docker compose exec -T db sh -c 'dropdb -U "$POSTGRES_USER" --if-exists "$POSTGRES_DB"; createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$backup"
```

Verifica la copia antes de depender de ella y no guardes dumps en el repositorio.

## Actualizaciones

Para actualizar el hub después de subir cambios al repositorio:

```sh
git pull
docker compose up --build -d
```

Para seguir el perfil Tailscale, utiliza los dos archivos Compose también al actualizar. PostgreSQL guarda su estado en el volumen `postgres_data`; el hub recrea tablas automáticamente al iniciar. Realiza y guarda copias de seguridad de la base de datos antes de actualizar o administrar volúmenes.

## Seguridad

- No confirmes `.env`, configuraciones locales, tokens, claves privadas, logs ni copias de bases de datos.
- El `.gitignore` excluye secretos y archivos generados; confirma `git status` antes de preparar un commit.
- Mantén la interfaz en loopback o detrás de un proxy inverso con TLS y autenticación de usuarios. El hub aún no implementa inicio de sesión ni autorización por roles.
- Limita el puerto del agente a los nodos autorizados en Tailscale; usa un token distinto por agente.
- Trata logs, eventos, backups y errores de ingesta como información sensible de infraestructura.
- La conexión del agente usa TLS con verificación de certificado; no desactives esa verificación para resolver problemas de confianza.

## Documentación adicional

- [Arquitectura](docs/architecture.md)
- [Plan de trabajo](docs/work-plan.md)
- [Contrato de eventos](docs/schemas/security-event.schema.json)
- [Contrato de salud del agente](docs/schemas/agent-health.schema.json)
- [Agente Linux](agent/README.md)
- [Hub](hub/README.md)
- [Frontend](frontend/README.md)
