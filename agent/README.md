# Agente Yankuilotl para Linux

Servicio persistente `systemd` que lee logs locales y entrega eventos normalizados al hub a través de una API HTTPS. No usa SSH ni ejecuta comandos remotos. El hub puede consultar `GET /v1/health`, leer páginas con `GET /v1/events?after=<cursor>&limit=250` y confirmar hasta un cursor persistido con `POST /v1/ack` y `{"through": <cursor>}`. Todos esos endpoints requieren `Authorization: Bearer <token>`; `/healthz` solo devuelve disponibilidad.

## Instalación inicial

Requiere Linux con systemd y Python 3.11 o posterior. Ejemplo para Debian/Ubuntu; adapta rutas y grupos al host:

```sh
sudo bash ./agent/install-systemd.sh \\
  ./agent/agent.staging.example.toml \\
  ./agent/agent.env \\
  ./agent/agent.crt \\
  ./agent/agent.key \\
  adm
```

Edita el TOML y configura las rutas reales. Concede al usuario del servicio lectura solamente sobre esos logs; revisa antes los permisos efectivos de los archivos. El argumento opcional `adm` en el ejemplo agrega ese grupo solo si existe y da acceso a esos logs.

Para habilitar auth/sistema, deja las dos secciones `linux-auth` y `linux-syslog` del ejemplo en el TOML activo. En Debian/Ubuntu el grupo `adm` suele dar lectura a ambos; en otras distribuciones usa el grupo que corresponda y cambia las rutas (`/var/log/secure`, `/var/log/messages`). Si ya instalaste una versión anterior, instala el `collector.py` y `config.py` del checkout actualizado en `/opt/yankuilotl-agent/yankuilotl_agent/`, conserva el TOML, token y certificados existentes, y reinicia `yankuilotl-agent.service`.

Genera una credencial individual de al menos 32 caracteres y guárdala en `/etc/yankuilotl-agent/agent.env` con modo `0640`, propietario `root` y grupo `yankuilotl-agent`:

Usa el formato de [agent.env.example](agent.env.example), reemplazando el valor de ejemplo por un secreto único.

Configura `tls_cert` y `tls_key` con el certificado del nombre Tailscale del host (por ejemplo, emitido para ese nodo mediante `tailscale cert`). Protege la clave privada para lectura por root y el grupo del servicio. Limita el puerto configurado (por defecto `9081`) con ACL de Tailscale/firewall para que solo el hub pueda acceder. La API exige token y TLS aunque el puerto esté dentro del tailnet.

Instala y activa el servicio:

```sh
sudo install -o root -g root -m 0644 agent/yankuilotl-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now yankuilotl-agent.service
sudo systemctl status yankuilotl-agent.service
```

## Comportamiento y límites de esta primera entrega

- Suricata, `auth.log` y `syslog` se siguen incrementalmente por byte offset e identidad del archivo; las líneas incompletas se vuelven a intentar en el siguiente ciclo. Suricata solo guarda `alert` por defecto. En `suricata-eve`, `event_types` admite `alert`, `http`, `dns` y `tls`; solo los tipos habilitados se normalizan y pasan a la cola SQLite, así los demás no se envían al hub ni ocupan espacio nuevo en PostgreSQL.
- CrowdSec se carga como JSON/JSON comprimido con límite de tamaño y deduplicación por contenido normalizado.
- El formato `auth_syslog` parsea syslog RFC3164 e ISO de Linux. `kind = "auth"` extrae éxitos/fallos de SSH/PAM, sesiones y uso de `sudo`/`su`; `kind = "system"` conserva errores de servicios y sistema. Ajusta las rutas por distribución (`/var/log/secure` en algunas distribuciones) y configura los permisos mínimos de lectura.
- Los formatos `web_access` y `web_error` leen Nginx/Apache en formato combinado y logs JSON comunes de Caddy/Traefik. Extraen IP, ruta sin query string, método, estado HTTP y user-agent; el recolector de errores guarda nivel y mensaje sanitizado. Configura `web-access` y `web-error` con las rutas reales del host.
- Para Nginx con CrowdSec, configura `nginx-bouncer` apuntando al mismo `/var/log/nginx/error.log`: extrae solo mensajes del bouncer CrowdSec y diferencia decisiones reportadas de denegaciones observadas en el log. `crowdsec-firewall-bouncer` lee `/var/log/crowdsec-firewall-bouncer.log` y normaliza altas, retiradas y errores. Las decisiones de CrowdSec con vencimiento quedan clasificadas como activas/vencidas según su duración; las decisiones sin vencimiento quedan marcadas aparte. Ajusta rutas y permisos de solo lectura según la distribución.
- Para DNS, `dnsmasq-queries` lee `/var/log/syslog` y extrae consultas `query[...]`, respuestas/caché y respuestas negativas de dnsmasq. Habilita `log-queries` en la configuración de dnsmasq y reinicia el servicio; el agente requiere permiso de solo lectura al archivo. Cambia la ruta a `/var/log/daemon.log` si tu distribución registra syslog allí. Los eventos de respuesta que emite dnsmasq no siempre contienen la IP del cliente, por lo que esta se muestra en las consultas cuando el log la incluye.
- El formato `ufw_rules` lee `/etc/ufw/ufw.conf`, `user.rules` y `user6.rules` en modo solo lectura, y envía una instantánea periódica de las reglas explícitas IPv4/IPv6 cuando cambian o cada minuto. Para habilitarlo sin ejecutar `ufw` como root, concede lectura a la cuenta del agente: `sudo setfacl -m u:yankuilotl-agent:r /etc/ufw/ufw.conf /etc/ufw/user.rules /etc/ufw/user6.rules`. Comprueba los permisos después de modificar reglas, porque UFW puede recrear sus archivos. La vista representa la configuración persistida y no consulta el estado efectivo de iptables/nftables.
- CrowdSec usa estas rutas en `agent.toml`: `crowdsec-main-log` sigue `/var/log/crowdsec.log*` (incluye el log activo y rotaciones de texto que coincidan con el patrón); `crowdsec-alerts` descubre archivos JSON en `/var/log/crowdsec/*.json` cuando existen. El directorio de alertas es opcional: si CrowdSec no está configurado para escribir allí, la fuente aparecerá como no disponible. Concede lectura al usuario del agente sobre `/var/log/crowdsec.log` y los JSON, además de permiso de búsqueda (`x`) en cada directorio padre. Ejemplo ACL para los logs actuales: `sudo setfacl -m u:yankuilotl-agent:r /var/log/crowdsec.log` y `sudo setfacl -m u:yankuilotl-agent:rx /var/log/crowdsec`.
- CrowdSec no escribe sus alertas en JSON por defecto. `sudo bash agent/install-crowdsec-export.sh` actualiza el código del agente, instala un temporizador que las exporta cada minuto con `cscli` (solo lectura) a `/var/log/crowdsec/yankuilotl-alerts.json` y agrega la fuente a `agent.toml` si falta. No incluye la lista comunitaria (CAPI). Para desactivarlo: `sudo systemctl disable --now yankuilotl-crowdsec-export.timer`.
- `crowdsec-config`, `crowdsec-acquis-config`, `crowdsec-collections`, `crowdsec-parsers` y `crowdsec-data` inventarían respectivamente `/etc/crowdsec/config.yaml`, `/etc/crowdsec/acquis.yaml`, `/etc/crowdsec/collections`, `/etc/crowdsec/parsers` y `/var/lib/crowdsec/data`. Esta vista recoge solo ruta relativa, tipo, tamaño, fecha de modificación y huella de metadatos; no abre ni copia el contenido YAML, las colecciones, los parsers ni la base de datos. Para esas fuentes, el usuario del servicio necesita permiso de búsqueda/lectura de directorios para recorrerlos y consultar metadatos, incluido el permiso de búsqueda en los directorios padre. Por ejemplo, concede `rx` a los directorios de configuración y búsqueda recursiva a los inventarios: `sudo setfacl -m u:yankuilotl-agent:rx /etc/crowdsec /var/lib/crowdsec /var/lib/crowdsec/data`; `sudo find /etc/crowdsec/collections /etc/crowdsec/parsers /var/lib/crowdsec/data -type d -exec setfacl -m u:yankuilotl-agent:rx {} +`. Repite el `find` si CrowdSec crea nuevos subdirectorios. Solo se reportan cambios detectados en el inventario, no versiones ni contenido de configuración.
- El formato `host_telemetry` toma cada `telemetry_interval_seconds` (60 por defecto) CPU, memoria, uso de los puntos de montaje configurados, tasas RX/TX por interfaz y presencia de procesos listados en `services`. Usa `/proc` y la librería estándar; `services` indica presencia de proceso, no el estado de una unidad systemd. La primera muestra no tiene porcentaje de CPU ni tasa de red porque requiere comparar dos lecturas. Las muestras se deduplican por host/fuente/intervalo.
- Los eventos de autenticación incluyen usuario, proceso, host del log e IP remota cuando se puede extraer. Para reducir exposición accidental, los argumentos de comandos `sudo` se omiten; solo se conserva el ejecutable.
- Antes de encolar se filtra el ruido (`noise.py`, idéntico en el hub). Se descartan: eventos internos `SURICATA ...`, `ET INFO` originados fuera de la red propia, avisos de Nginx por debajo de `error`, archivos inexistentes y fallos TLS de clientes, estáticos y healthchecks correctos, sesiones de cron y mensajes tipo `0 errors`. Las alertas de Suricata, los errores web, de servicios y de CrowdSec se guardan una vez por hora por regla/origen/destino o mensaje. Los `ET INFO` que origina un equipo propio se guardan como `suricata_info` con prioridad 3.
- La cola es SQLite bajo `/var/lib/yankuilotl-agent`; conserva eventos hasta que el hub confirme el cursor. Al alcanzar `max_queue_events`, elimina primero el tráfico rutinario más antiguo (peticiones web, DNS, telemetría) y después el resto, y aumenta `dropped_events` en el estado de salud.
- El límite inicial es 50 MiB por línea de Suricata/auth/syslog/web o por archivo JSON de CrowdSec. Los logs de texto `.gz` rotados se omiten; conserva los logs activos fuera de patrones comprimidos hasta añadir importación histórica.
- `events_parsed`, `lines_read` y `parse_errors` son contadores acumulados desde que se instaló el agente. La salud indica fuentes no disponibles o registros inválidos.
- Para investigar tráfico detallado durante un periodo, cambia temporalmente `event_types` en `agent.toml` a `event_types = ["alert", "http", "dns", "tls"]` (o añade solo los tipos necesarios) y reinicia `yankuilotl-agent.service`. Al terminar, vuelve a `["alert"]` y reinicia. El cambio solo afecta las líneas nuevas que el agente todavía no haya leído; los eventos que ya están en la cola local o en PostgreSQL se conservan y siguen su curso normal, incluida la retención PostgreSQL de 60 días. Este filtro no modifica lo que Suricata escribe en el `eve.json` local.
- El endpoint `/healthz` no requiere autenticación y revela solo que el servicio responde. Los datos de salud y eventos sí requieren token.
