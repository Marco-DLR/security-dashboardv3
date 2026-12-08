# Yankuilotl Web

Frontend React + TypeScript + Vite para reemplazar gradualmente la interfaz Streamlit.

## Desarrollo

1. Inicia el hub FastAPI en `http://127.0.0.1:8080` con `YANKUILOTL_HUB_CONFIG` y `YANKUILOTL_DATABASE_URL` configurados.
2. Ejecuta `npm install` y `npm run dev` dentro de `frontend/`.
3. Vite reenvía `/api/*` y `/healthz` al hub local.

La aplicación actualiza los datos cada 30 segundos, incluye estado de carga, errores recuperables y vistas de resumen, eventos, hosts/sensores e informes. Eventos muestra los 100 más recientes recibidos por la API; las búsquedas y filtros disponibles operan sobre esa página. El hub aún no ofrece identidad/roles de usuario, así que la interfaz debe permanecer detrás de un reverse proxy con autenticación y no exponerse directamente.
