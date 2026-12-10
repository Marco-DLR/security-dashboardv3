# Plan de trabajo

## Fase 1 — Contratos y arquitectura

- [x] Definir la topología hub/agentes y los límites de confianza.
- [x] Definir un contrato versionado común para eventos y salud.
- [ ] Acordar despliegue de agentes (Docker o servicio del sistema) y autenticación agente-hub.

**Salida:** arquitectura y contratos revisables antes de iniciar la migración de código.

## Fase 2 — Agente Python

- [x] Crear configuración validada y servicio persistente `systemd`.
- [x] Implementar lectores locales iniciales para Suricata y CrowdSec, normalización al contrato común y checkpoint por fuente.
- [x] Añadir lector incremental de syslog Linux para eventos SSH/PAM, `sudo`/`su` y errores de sistema/servicios.
- [x] Implementar API HTTPS privada del agente, token de acceso, límites de lectura/lote y reporte de salud.
- [x] Añadir cola SQLite acotada, IDs estables para reintentos y confirmación explícita del hub.
- [x] Preparar instalador y configuración del nodo piloto `StagingYankuilotlMV`.
- [ ] Validar instalación/permisos en un host Linux real y definir el alta/revocación individual de identidades del hub.

**Criterio de salida:** reinicios y desconexiones temporales no provocan pérdida silenciosa ni duplicación de eventos.

## Fase 3 — Hub, API y almacenamiento

- [x] Implementar configuración de agentes y polling HTTPS autenticado por credencial individual.
- [x] Añadir configuración para el proxy SOCKS5 del sidecar Tailscale cuando el hub corre en Docker.
- [x] Persistir eventos, cursores, salud y errores de contrato en PostgreSQL.
- [x] Exponer consultas paginadas, filtros básicos y primer resumen para el frontend.
- [ ] Añadir operación de alta/revocación de agentes y autenticación/autorización de usuarios para la API.
- [ ] Desplegar y validar junto con agentes en un tailnet y PostgreSQL reales.
- Sustituir la conexión SSH existente cuando la ingesta del agente esté validada.

**Criterio de salida:** hub y agente intercambian datos con identidad por host y registro de errores de ingesta.

## Fase 4 — Métricas e informes

- [x] Iniciar los cuatro bloques en el resumen de API/UI: volumen/severidad, efectividad/respuesta, correlación/impacto y salud.
- [ ] Completar agregaciones temporales, comparaciones entre periodos y métricas de respuesta con datos reales.
- [x] Añadir auth/sistema al agente, panel de salud por archivo, vista de actividad y correlación de fallos de login con IPs de red.
- [x] Añadir proxy/web al agente, métricas HTTP/ruta/user-agent, salud por log y correlación de errores web con red/auth.
- [x] Añadir telemetría local de host (CPU, memoria, disco, red y procesos configurados) con muestreo periódico y vista individual por host.
- [x] Añadir decisiones de CrowdSec, registros del firewall bouncer y evidencia de denegaciones del bouncer Nginx en una sección Firewall y bouncers.
- [x] Mostrar en esa sección las reglas UFW IPv4/IPv6 y el estado habilitado configurado, por host.
  - [x] Añadir lectura del log principal y alertas JSON opcionales de CrowdSec, y monitoreo de metadatos de su configuración, colecciones, parsers y directorio de datos.
- [x] Añadir consultas, respuestas y errores de dnsmasq; métricas DNS y una sección individual con salud del recolector.
- [x] Añadir feed CTI opcional de ThreatFox con correlación local de IPs/dominios, reputación, confianza, referencias y estado de sincronización.
- [x] Generar y persistir reportes por mes, con recarga, descarga e impresión para las seis secciones de datos y el reporte general.
- [ ] Instalar la versión actualizada en el host piloto y verificar permisos/ingesta real.
- Añadir fuentes siguientes: telemetría de contenedores y GeoIP/ASN local.
- Presentar primero tendencias e incidentes correlacionados; dejar los listados extensos como anexos filtrables.
- Asociar acciones sugeridas con hallazgos relevantes.

## Fase 5 — Frontend React

- [x] Crear la aplicación React/TypeScript separada del backend.
- [x] Implementar vistas iniciales de resumen, eventos, hosts/agentes, salud y reportes sobre la API.
- [ ] Añadir autenticación, filtros temporales/servidor completos, exportación de reportes y validación visual en distintos tamaños.
- Mantener Streamlit durante la comparación funcional y retirarlo al completar la migración.

## Fase 6 — Despliegue Docker

- [x] Definir Dockerfiles del hub/API y frontend, más PostgreSQL y almacenamiento persistente en Compose.
- [x] Preparar despliegue central, configuración por entorno, volumen de datos y health checks; el agente se instala como servicio del sistema en cada host.
- [x] Construir las imágenes y validar el arranque completo local con Docker Engine.
- [x] Preparar un overlay Compose para conectar el hub a Tailscale sin depender de la red del host.
- [ ] Añadir autenticación de usuarios/proxy, validar secretos/certificados reales, backups y recuperación en el entorno de destino.
- Documentar instalación, actualización, backup y recuperación.
