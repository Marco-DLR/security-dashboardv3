# Arquitectura objetivo

## Estado

Propuesta inicial para guiar la migración desde el dashboard Streamlit actual.

## Componentes

- **Agente Python por host:** servicio persistente que lee fuentes locales, guarda checkpoints y expone una API de ingesta/estado accesible únicamente por la red privada Tailscale.
- **Hub central:** consulta agentes registrados, recibe lotes de eventos, aplica validación e idempotencia y almacena eventos y estado de sensores.
- **API de plataforma:** sirve consultas, agregaciones e informes al frontend. En la primera entrega puede formar parte del mismo backend del hub (monolito modular).
- **Frontend React:** consume exclusivamente la API; no accede a archivos ni a agentes directamente.
- **PostgreSQL:** almacenamiento central para eventos normalizados, hosts, agentes, fuentes y salud.

## Flujo inicial

1. El agente se inicia como servicio del sistema y carga su configuración local.
2. El hub consulta agentes registrados usando sus direcciones Tailscale y una credencial individual por agente.
3. El agente lee Suricata, CrowdSec, syslog Linux de autenticación/sistema y logs de proxy/web desde el host, transforma los registros al contrato común y mantiene checkpoints locales.
4. El hub lee eventos paginados (`GET /v1/events?after=<cursor>&limit=<n>`), registra salud y guarda los eventos. Solo confirma (`POST /v1/ack`) después de persistirlos.
5. La API expone filtros y agregaciones; React presenta alertas, correlaciones, salud y reportes.

La conexión del hub al agente debe estar limitada por ACL de Tailscale. La API del agente debe validar identidad/autorización además de depender de la red privada; no debe ofrecer ejecución de comandos remotos. Los secretos se proporcionan por configuración segura, nunca se escriben en logs ni se guardan en el repositorio.

## Decisiones para la primera versión

- Mantener un **monolito modular** en Python para hub y API hasta que la carga justifique separar servicios.
- Usar **HTTP sobre HTTPS** dentro del tailnet para consultas y transferencia por lotes; el agente corre continuamente y conserva una cola local acotada para desconexiones. No es necesario mantener una conexión TCP permanente para que el servicio esté siempre activo.
- Cuando el hub corre en Docker en un host que ya pertenece a Tailscale, añadir el perfil `docker-compose.tailnet.yml`: un cliente Tailscale de usuario-espacio y proxy SOCKS5 da al hub acceso a MagicDNS y a los nodos remotos sin intentar reutilizar la red privada del host.
- Empezar con PostgreSQL. Añadir un broker solo si la tasa de eventos o el procesamiento asíncrono lo requieren.
- Versionar el contrato (`schema_version`) y preservar campos de origen bajo `attributes`, evitando acoplar el frontend al formato de Suricata o CrowdSec.
- El `event_id` se calcula de forma estable a partir de identidad del host, fuente y posición del registro (por ejemplo, inode/offset); reintentar un lote conserva el mismo ID y permite deduplicar.
- Mantener Streamlit temporalmente como consumidor/visualizador de referencia durante la migración. Retirar SSH y Streamlit cuando los reemplazos estén operativos y validados.

## Mapeo inicial de fuentes actuales

| Campo actual | Campo normalizado |
| --- | --- |
| Suricata `timestamp` | `observed_at` |
| Suricata `event_type` | `event_type` |
| Suricata `src_ip`, `dest_ip`, `dest_port`, `proto` | campos de red de nivel superior |
| Suricata `alert.severity`, `alert.signature` | `severity`, `rule_name` |
| Suricata `alert.category`, `app_proto`, contexto HTTP/DNS/TLS | `attributes` |
| CrowdSec `created_at` / `start_at` | `observed_at` |
| CrowdSec IP y escenario | `src_ip`, `rule_name` |
| CrowdSec decisión, duración, ASN, país, rango y mensaje | `attributes` |
| SSH/PAM `Accepted` / `Failed`, usuario e IP de origen | `event_type`, `src_ip`, `attributes` |
| `sudo` / `su`, proceso y sesión | `event_type`, `attributes` (se omiten argumentos de comando) |
| Errores de servicios extraídos de syslog | `event_type = service_error`, `rule_name`, `attributes` |
| Acceso web combinado o JSON (método, ruta, código, cliente y user-agent) | `event_type`, `src_ip`, `attributes` |
| Errores Nginx/Apache/JSON | `event_type = web_server_error`, `attributes.level`, `attributes.message` |

## Límites de confianza

- Un agente solo lee las rutas y métricas explícitamente configuradas en su propio host.
- En el MVP, el hub registra los agentes desde un archivo de configuración fuera del repositorio, con un token distinto por host. La rotación/revocación operativa y el alta desde la interfaz quedan para la siguiente etapa.
- Los lotes tienen límites de tamaño, número de eventos y frecuencia. La cola local también tiene límites y reporta descartes.
- Los eventos no confiables se tratan como datos; nunca se evalúan como código ni se interpolan en comandos.
- Se aplican retención configurable y controles de acceso a consultas, exportaciones y datos sensibles.

## Métricas del reporte

Las consultas de reporte se agrupan en cuatro bloques: volumen y severidad; efectividad y respuesta; impacto y correlación; salud de sensores. La salud debe acompañar a los resultados para distinguir ausencia de actividad de ausencia de datos.
