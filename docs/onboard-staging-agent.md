# Alta del primer agente en staging

Nodo piloto detectado en el tailnet: `StagingYankuilotlMV` (`sstg.tail5cb3d8.ts.net`), Linux. El puerto TCP 9081 aún no responde.

## 1. Preparar el hub

1. Copia `hub/hub.staging.example.toml` a `hub/hub.staging.toml`.
2. En `.env`, cambia `YANKUILOTL_HUB_CONFIG_FILE` a `./hub/hub.staging.toml` y añade un token aleatorio a `YANKUILOTL_AGENT_TOKEN_STAGING`.
3. En el panel de administración Tailscale, crea una auth key para el nodo `yankuilotl-hub`. Ponla en `TS_AUTHKEY` dentro de `.env`; no la compartas por chat ni la guardes en Git.
4. Levanta la capa Tailscale con `docker compose -f docker-compose.yml -f docker-compose.tailnet.yml up -d`. Esta crea una identidad Tailscale propia para el hub y conecta sus consultas al proxy SOCKS5 del sidecar.

## 2. Instalar el agente en staging

Transfiere el directorio `agent/` del checkout actualizado al host por un canal privado (o actualiza el checkout desde GitHub cuando los cambios estén publicados). Copia `agent/agent.staging.example.toml` como `agent.toml`. Suricata queda configurado para guardar únicamente alertas (`event_types = ["alert"]`); agrega `http`, `dns` o `tls` solo durante una investigación para evitar que esos eventos de volumen alto lleguen a la base central. Confirma las rutas de Suricata/CrowdSec y de cada servicio disponible. Para Nginx usa `web-access` (`/var/log/nginx/access.log`) y `web-error` (`/var/log/nginx/error.log`); en Apache suelen estar bajo `/var/log/apache2/`. Caddy/Traefik deben escribir logs JSON y sus rutas se configuran en esos mismos recolectores.

En el mismo host, crea `agent.env` con el mismo valor que `YANKUILOTL_AGENT_TOKEN_STAGING` del hub, pero usando el nombre `YANKUILOTL_AGENT_TOKEN`. Genera un certificado para `sstg.tail5cb3d8.ts.net` en ese nodo Tailscale y deja el certificado y su clave disponibles para el instalador.

Ejecuta como root desde el paquete extraído:

```sh
sudo bash ./agent/install-systemd.sh ./agent.toml ./agent.env ./agent.crt ./agent.key adm
```

Usa `adm` solo si ese grupo existe y tiene lectura sobre los logs configurados; en Debian/Ubuntu suele habilitar `auth.log`, `syslog` y logs Nginx. Para Apache, Caddy o Traefik concede al servicio solo el grupo necesario para sus archivos. El instalador crea el usuario de sistema, protege credenciales/certificados, instala la unidad y la habilita. Revisa con `systemctl status yankuilotl-agent` y `journalctl -u yankuilotl-agent -n 100`.

Al actualizar un agente existente, copia `agent/yankuilotl_agent/collector.py` y `agent/yankuilotl_agent/config.py` del checkout actualizado a `/opt/yankuilotl-agent/yankuilotl_agent/`, incorpora las fuentes necesarias al TOML instalado sin reemplazar el `agent_id` ni las rutas locales, y reinicia el servicio.

## 3. Verificar la conexión

Permite el puerto TCP 9081 desde la identidad `yankuilotl-hub` mediante las ACL de Tailscale y reglas del host. El hub validará el certificado TLS, autenticará el token, guardará los eventos antes de confirmar el cursor y actualizará la salud del agente.

La capa del hub requiere una auth key de Tailscale porque Docker Desktop no comparte la red del cliente Tailscale del host con los contenedores. El proxy SOCKS5 en espacio de usuario permite ese acceso y mantiene la configuración local actual intacta hasta que se active el overlay.
