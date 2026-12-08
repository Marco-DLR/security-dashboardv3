# Plan de trabajo

## Fase 1 — Contratos y arquitectura

- [x] Definir la topología hub/agentes y los límites de confianza.
- [x] Definir un contrato versionado común para eventos y salud.
- [ ] Acordar despliegue de agentes (Docker o servicio del sistema) y autenticación agente-hub.

**Salida:** arquitectura y contratos revisables antes de iniciar la migración de código.

## Fase 2 — Agente Python

- [x] Crear configuración validada y servicio persistente `systemd`.
- [x] Implementar lectores locales iniciales para Suricata y CrowdSec, normalización al contrato común y checkpoint por fuente.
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
- Añadir fuentes en orden: autenticación/sistema; proxy/web; telemetría de host/contenedores; firewall/bouncers/DNS; CTI/reputación.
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
ñ- [ ] Añadir autenticación de usuarios/proxy, validar secretos/certificados reales, backups y recuperación en el entorno de destino.
- Documentar instalación, actualización, backup y recuperación.
