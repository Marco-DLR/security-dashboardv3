#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Ejecuta este instalador como root (sudo)." >&2
  exit 1
fi

if [[ "$#" -lt 4 || "$#" -gt 5 ]]; then
  echo "Uso: $0 CONFIG.toml TOKEN.env TLS_CERT TLS_KEY [GRUPOS_SUPLEMENTARIOS]" >&2
  exit 2
fi

source_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
config_source="$1"
env_source="$2"
cert_source="$3"
key_source="$4"
supplementary_groups="${5:-}"

for source_file in "$config_source" "$env_source" "$cert_source" "$key_source"; do
  if [[ ! -f "$source_file" ]]; then
    echo "No existe el archivo requerido: $source_file" >&2
    exit 1
  fi
done

python_version="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if ! python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 11))'; then
  echo "Se requiere Python 3.11 o posterior; encontrado ${python_version}." >&2
  exit 1
fi

if [[ -n "$supplementary_groups" && ! "$supplementary_groups" =~ ^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$ ]]; then
  echo "La lista de grupos suplementarios no es válida." >&2
  exit 2
fi

if ! getent group yankuilotl-agent >/dev/null; then
  groupadd --system yankuilotl-agent
fi
if ! id -u yankuilotl-agent >/dev/null 2>&1; then
  useradd --system --gid yankuilotl-agent --home-dir /var/lib/yankuilotl-agent --create-home --shell /usr/sbin/nologin yankuilotl-agent
fi

install -d -o root -g yankuilotl-agent -m 0750 /etc/yankuilotl-agent
install -d -o root -g root -m 0755 /opt/yankuilotl-agent/yankuilotl_agent
cp -R "$source_root/yankuilotl_agent/." /opt/yankuilotl-agent/yankuilotl_agent/
install -o root -g yankuilotl-agent -m 0640 "$config_source" /etc/yankuilotl-agent/agent.toml
install -o root -g yankuilotl-agent -m 0640 "$env_source" /etc/yankuilotl-agent/agent.env
install -o root -g yankuilotl-agent -m 0640 "$cert_source" /etc/yankuilotl-agent/agent.crt
install -o root -g yankuilotl-agent -m 0640 "$key_source" /etc/yankuilotl-agent/agent.key
install -o root -g root -m 0644 "$source_root/yankuilotl-agent.service" /etc/systemd/system/yankuilotl-agent.service

if [[ -n "$supplementary_groups" ]]; then
  install -d -o root -g root -m 0755 /etc/systemd/system/yankuilotl-agent.service.d
  printf '[Service]\nSupplementaryGroups=%s\n' "$supplementary_groups" > /etc/systemd/system/yankuilotl-agent.service.d/10-log-access.conf
  chmod 0644 /etc/systemd/system/yankuilotl-agent.service.d/10-log-access.conf
fi

systemctl daemon-reload
systemctl enable --now yankuilotl-agent.service
systemctl restart yankuilotl-agent.service
systemctl --no-pager --full status yankuilotl-agent.service
