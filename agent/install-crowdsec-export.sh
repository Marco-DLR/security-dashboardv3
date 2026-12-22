#!/usr/bin/env bash
# Actualiza el código del agente y activa la exportación de alertas de CrowdSec.
# Conserva token y certificados; en agent.toml solo agrega la fuente si falta. Se puede repetir.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Ejecuta este instalador como root (sudo)." >&2
  exit 1
fi

source_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
agent_root=/opt/yankuilotl-agent
config=/etc/yankuilotl-agent/agent.toml
output=/var/log/crowdsec/yankuilotl-alerts.json
stamp="$(date +%Y%m%d-%H%M%S)"

if ! command -v cscli >/dev/null; then
  echo "No se encontró cscli: CrowdSec no está instalado directamente en este servidor." >&2
  exit 1
fi
if [[ ! -f "$config" || ! -d "$agent_root/yankuilotl_agent" ]]; then
  echo "El agente Yankuilotl no está instalado en este servidor." >&2
  exit 1
fi

if [[ ! -d /var/log/crowdsec ]]; then
  install -d -o root -g yankuilotl-agent -m 0750 /var/log/crowdsec
fi
install -o root -g root -m 0755 "$source_root/crowdsec_export.py" "$agent_root/crowdsec_export.py"

echo "Probando la exportación..."
python3 "$agent_root/crowdsec_export.py"
if ! runuser -u yankuilotl-agent -- test -r "$output"; then
  # La carpeta ya existía con otros permisos: se concede solo el paso a la cuenta del agente.
  if command -v setfacl >/dev/null; then
    setfacl -m u:yankuilotl-agent:rx /var/log/crowdsec
  fi
  if ! runuser -u yankuilotl-agent -- test -r "$output"; then
    echo "El agente no puede leer $output. Instala el paquete acl y repite este instalador." >&2
    exit 1
  fi
fi

cp -a "$agent_root/yankuilotl_agent" "$agent_root/respaldo-$stamp"
install -o root -g root -m 0644 "$source_root"/yankuilotl_agent/*.py "$agent_root/yankuilotl_agent/"

if python3 - "$config" "$output" <<'PY'
import fnmatch, sys, tomllib
with open(sys.argv[1], "rb") as stream:
    sources = tomllib.load(stream).get("sources", [])
covered = any(s.get("format") == "crowdsec_json" and fnmatch.fnmatch(sys.argv[2], str(s.get("path", ""))) for s in sources)
raise SystemExit(0 if covered else 1)
PY
then
  echo "agent.toml ya incluye las alertas de CrowdSec."
else
  cp -a "$config" "$config.respaldo-$stamp"
  source_id=crowdsec-alerts
  if grep -Eq '^[[:space:]]*source_id[[:space:]]*=[[:space:]]*"crowdsec-alerts"' "$config"; then
    source_id=crowdsec-alerts-export
  fi
  printf '\n[[sources]]\nsource_id = "%s"\nkind = "firewall"\nproduct = "crowdsec"\npath = "%s"\nformat = "crowdsec_json"\n' "$source_id" "$output" >> "$config"
  if ! python3 -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "$config"; then
    cp -a "$config.respaldo-$stamp" "$config"
    echo "No se pudo agregar la fuente a agent.toml; se restauró el original." >&2
    exit 1
  fi
  echo "Fuente $source_id agregada a agent.toml."
fi

install -o root -g root -m 0644 "$source_root/yankuilotl-crowdsec-export.service" "$source_root/yankuilotl-crowdsec-export.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now yankuilotl-crowdsec-export.timer
systemctl restart yankuilotl-agent.service
sleep 3
if ! systemctl is-active --quiet yankuilotl-agent.service; then
  echo "El agente no arrancó. Revisa: journalctl -u yankuilotl-agent -n 30 --no-pager" >&2
  echo "Código anterior en $agent_root/respaldo-$stamp" >&2
  exit 1
fi
echo "Listo: el agente está activo y las alertas se exportan cada minuto."
