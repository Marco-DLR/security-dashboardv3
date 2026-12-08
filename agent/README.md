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

- Suricata se sigue incrementalmente por byte offset y por identidad de archivo; las líneas incompletas se vuelven a intentar en el siguiente ciclo.
- CrowdSec se carga como JSON/JSON comprimido con límite de tamaño y deduplicación por contenido normalizado.
- La cola es SQLite bajo `/var/lib/yankuilotl-agent`; conserva eventos hasta que el hub confirme el cursor. Al alcanzar `max_queue_events`, elimina los eventos más antiguos y aumenta `dropped_events` en el estado de salud.
- El límite inicial es 50 MiB por línea de Suricata o por archivo JSON de CrowdSec. Los logs Suricata `.gz` rotados se omiten en esta versión y deben conservarse fuera de ese patrón hasta añadir importación histórica comprimida.
- `events_parsed`, `lines_read` y `parse_errors` son contadores acumulados desde que se instaló el agente. La salud indica fuentes no disponibles o registros inválidos.
- El endpoint `/healthz` no requiere autenticación y revela solo que el servicio responde. Los datos de salud y eventos sí requieren token.
