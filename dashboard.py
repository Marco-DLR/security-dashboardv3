import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import plotly.express as px
from io import BytesIO
from datetime import datetime, timedelta
import os
import platform
import socket
import ipaddress
import fnmatch
import posixpath
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.pdfgen import canvas
try:
    import paramiko
except ImportError:
    paramiko = None

from parsers.parser_suricata import combine_suricata_dataframes, load_suricata_logs, load_suricata_stream
from parsers.parser_crowdsec import combine_crowdsec_dataframes, load_crowdsec_logs, load_crowdsec_stream

IGNORED_ALERT_IPS = {
    '168.63.129.16',
    '40.119.46.219',
    '10.1.0.4',
    '10.1.0.5',
    '172.16.0.4',
}


def filter_ignored_alert_ips(alerts_df, ignored_ips):
    if alerts_df.empty:
        return alerts_df

    mask = pd.Series(False, index=alerts_df.index)
    for column in ["src_ip", "dest_ip"]:
        if column in alerts_df.columns:
            mask = mask | alerts_df[column].astype(str).isin(ignored_ips)

    return alerts_df[~mask]

st.set_page_config(
    page_title="SOC Security Dashboard",
    layout="wide",
    page_icon="ðŸ›¡"
)


if st.button("Actualizar datos", type="primary"):
    st.cache_data.clear()
    st.rerun()
def apply_dashboard_theme():
    st.markdown(
        """
        <style>
            :root {
                --brand-accent: #00FF9D;
                --brand-dark: #071A2F;
                --bg-main: #050D1A;
                --bg-surface: #0B1728;
                --bg-elev: #102136;
                --border: #1E3550;
                --text-main: #E6F1FF;
                --text-muted: #9FB3C8;
            }

            .stApp {
                background: radial-gradient(circle at 12% 0%, #0B1F35 0%, #071422 45%, #050D1A 100%);
                color: var(--text-main);
            }

            .block-container {
                padding-top: 1rem;
            }

            .yk-hero {
                border: 1px solid var(--border);
                border-left: 6px solid var(--brand-accent);
                border-radius: 14px;
                padding: 14px 18px;
                margin-bottom: 12px;
                background: linear-gradient(100deg, #071A2F 0%, #0A2443 60%, #0F2E53 100%);
                box-shadow: 0 10px 28px rgba(0, 0, 0, 0.35);
            }

            .yk-brand {
                color: var(--brand-accent);
                font-size: 1.65rem;
                font-weight: 800;
                letter-spacing: 0.8px;
                margin: 0;
            }

            .yk-sub {
                color: #D7E5F5;
                font-size: 0.95rem;
                margin-top: 2px;
            }

            h1, h2, h3, p, label, .stMarkdown, .stCaption {
                color: var(--text-main);
            }

            [data-testid="stMetric"] {
                background: var(--bg-surface);
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 10px 12px;
                box-shadow: 0 6px 20px rgba(0, 0, 0, 0.25);
            }

            [data-testid="stMetricLabel"] {
                color: var(--text-muted);
                font-weight: 600;
            }

            [data-testid="stMetricValue"] {
                color: var(--brand-accent);
                font-weight: 800;
            }

            .stTabs [data-baseweb="tab-list"] {
                gap: 8px;
            }

            .stTabs [data-baseweb="tab"] {
                height: 42px;
                border-radius: 10px;
                border: 1px solid var(--border);
                background: var(--bg-surface);
                color: var(--text-muted);
                font-weight: 600;
            }

            .stTabs [aria-selected="true"] {
                background: #0F2747 !important;
                border-color: var(--brand-accent) !important;
                color: var(--brand-accent) !important;
            }

            [data-testid="stSidebar"] {
                background: linear-gradient(180deg, #071A2F 0%, #0C2B4C 100%);
                border-right: 1px solid #1D3B5B;
            }

            [data-testid="stSidebar"] * {
                color: #E5EEF8;
            }

            [data-testid="stDataFrame"] {
                border: 1px solid var(--border);
                border-radius: 10px;
                overflow: hidden;
                background: var(--bg-surface);
            }

            div[data-testid="stPlotlyChart"] {
                border: 1px solid var(--border);
                border-radius: 12px;
                background: var(--bg-surface);
                padding: 6px;
            }
        </style>
        """,
        unsafe_allow_html=True,
    )


def style_figure(fig):
    fig.update_layout(
        template="plotly_dark",
        colorway=["#00FF9D", "#22D3EE", "#F59E0B", "#A78BFA", "#38BDF8"],
        paper_bgcolor="#0B1728",
        plot_bgcolor="#0B1728",
        font=dict(color="#E6F1FF"),
        margin=dict(l=20, r=20, t=40, b=20),
    )
    fig.update_xaxes(showgrid=True, gridcolor="#21364E", linecolor="#2A4460")
    fig.update_yaxes(showgrid=True, gridcolor="#21364E", linecolor="#2A4460")
    return fig
apply_dashboard_theme()

st.markdown(
    """
    <div class="yk-hero">
        <div class="yk-brand">Yankuilotl</div>
        <div class="yk-sub">SOC Security Dashboard</div>
    </div>
    """,
    unsafe_allow_html=True,
)

st.caption("Monitoreo de eventos de seguridad con visualizacion ejecutiva")

# -------------------
# CARGAR LOGS (CACHE)
# -------------------

def list_remote_files(sftp, remote_pattern):
    remote_dir = posixpath.dirname(remote_pattern) or "."
    filename_pattern = posixpath.basename(remote_pattern)
    files = []

    try:
        for item in sftp.listdir_attr(remote_dir):
            if fnmatch.fnmatch(item.filename, filename_pattern):
                files.append(posixpath.join(remote_dir, item.filename))
    except OSError:
        return []

    return sorted(files)


def load_suricata_logs_ssh(host, port, username, password, remote_pattern, max_files=80, max_events_total=2000000):
    if paramiko is None:
        raise RuntimeError("Paramiko no esta instalado en el entorno actual.")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=host,
        port=port,
        username=username,
        password=password,
        timeout=15,
        look_for_keys=False,
        allow_agent=False,
    )

    try:
        sftp = client.open_sftp()
        try:
            remote_files = list_remote_files(sftp, remote_pattern)
            remote_files = sorted(remote_files, reverse=True)
            if max_files:
                remote_files = remote_files[:max_files]

            dataframes = []
            loaded_events = 0
            for remote_file in remote_files:
                remaining_events = max_events_total - loaded_events
                if remaining_events <= 0:
                    break

                with sftp.open(remote_file, "rb") as remote_stream:
                    dataframes.append(
                        load_suricata_stream(
                            remote_stream,
                            source_name=remote_file,
                            max_events=remaining_events,
                            stop_after_limit=True,
                        )
                    )
                loaded_events += len(dataframes[-1])

            df = combine_suricata_dataframes(dataframes)
            df.attrs["data_source"] = f"ssh:{host}"
            return df
        finally:
            sftp.close()
    finally:
        client.close()


def load_suricata_logs_local(path_pattern, max_events_total=2000000):
    import glob

    files = sorted(glob.glob(path_pattern))
    if not files:
        files = [path_pattern] if os.path.exists(path_pattern) else []

    files = sorted(files, reverse=True)
    dataframes = []
    loaded_events = 0
    for path in files:
        remaining_events = max_events_total - loaded_events
        if remaining_events <= 0:
            break

        dataframes.append(
            load_suricata_logs(
                path,
                max_events=remaining_events,
                stop_after_limit=True,
            )
        )
        loaded_events += len(dataframes[-1])

    df = combine_suricata_dataframes(dataframes)
    df.attrs["data_source"] = "local"
    return df


def load_crowdsec_logs_ssh(host, port, username, password, remote_pattern, max_files=80):
    if paramiko is None:
        raise RuntimeError("Paramiko no esta instalado en el entorno actual.")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=host,
        port=port,
        username=username,
        password=password,
        timeout=15,
        look_for_keys=False,
        allow_agent=False,
    )

    try:
        sftp = client.open_sftp()
        try:
            remote_files = sorted(list_remote_files(sftp, remote_pattern), reverse=True)
            if max_files:
                remote_files = remote_files[:max_files]

            dataframes = []
            for remote_file in remote_files:
                with sftp.open(remote_file, "rb") as remote_stream:
                    dataframes.append(load_crowdsec_stream(remote_stream, source_name=remote_file))

            df = combine_crowdsec_dataframes(dataframes)
            df.attrs["data_source"] = f"ssh:{host}"
            return df
        finally:
            sftp.close()
    finally:
        client.close()


def load_crowdsec_logs_local(path_pattern):
    import glob

    files = sorted(glob.glob(path_pattern), reverse=True)
    if not files:
        files = [path_pattern] if os.path.exists(path_pattern) else []

    df = combine_crowdsec_dataframes([load_crowdsec_logs(path) for path in files])
    df.attrs["data_source"] = "local"
    return df


@st.cache_data(show_spinner="Cargando logs de seguridad...")
def load_data(data_config):
    source_type = data_config.get("source_type", "local")
    if source_type == "ssh":
        suricata = load_suricata_logs_ssh(
            data_config["host"],
            int(data_config["port"]),
            data_config["username"],
            data_config["password"],
            data_config["suricata_pattern"],
            int(data_config.get("max_files", 80)),
            int(data_config.get("max_events_total", 2000000)),
        )
        crowdsec = load_crowdsec_logs_ssh(
            data_config["host"],
            int(data_config["port"]),
            data_config["username"],
            data_config["password"],
            data_config.get("crowdsec_pattern", "/opt/yankuilotl/logs/crowdsec/*.json*"),
            int(data_config.get("max_crowdsec_files", data_config.get("max_files", 80))),
        )
    else:
        suricata = load_suricata_logs_local(
            data_config.get("suricata_pattern", "logs/eve.json"),
            int(data_config.get("max_events_total", 2000000)),
        )
        crowdsec = load_crowdsec_logs_local(data_config.get("crowdsec_pattern", "logs/crowdsec_alerts.json"))
    return suricata, crowdsec


default_data_config = {
    "source_type": "local",
    "suricata_pattern": "logs/eve.json",
    "crowdsec_pattern": "logs/crowdsec_alerts.json",
    "max_events_total": 2000000,
}
data_config = st.session_state.get("data_config", default_data_config)

try:
    suricata, crowdsec = load_data(data_config)
except Exception as exc:
    st.warning(f"No fue posible cargar los logs configurados: {exc}")
    suricata, crowdsec = pd.DataFrame(), pd.DataFrame()

for column in ["timestamp", "event_type", "src_ip", "dest_ip", "dest_port", "severity", "signature"]:
    if column not in suricata.columns:
        suricata[column] = pd.Series(dtype="object")

suricata["timestamp"] = pd.to_datetime(suricata["timestamp"], errors="coerce")

if suricata.attrs.get("truncated"):
    if suricata.attrs.get("partial_scan"):
        st.info(
            "Lectura optimizada activa: se detuvo al alcanzar el limite configurado. "
            f"Mostrando {suricata.attrs.get('loaded_events', 0):,} eventos recientes de "
            f"{len(suricata.attrs.get('source_files', [])):,} archivo(s) procesado(s)."
        )
    else:
        st.warning(
            "Se cargo una ventana reciente del log de Suricata para evitar problemas de memoria. "
            f"Mostrando {suricata.attrs.get('loaded_events', 0):,} eventos de "
            f"{suricata.attrs.get('total_valid_events', 0):,} validos."
        )


def parse_trusted_sources(raw_value):
    trusted = []
    for item in str(raw_value).replace(";", ",").split(","):
        candidate = item.strip()
        if not candidate:
            continue
        try:
            if "/" in candidate:
                trusted.append(ipaddress.ip_network(candidate, strict=False))
            else:
                trusted.append(ipaddress.ip_network(candidate + "/32", strict=False))
        except ValueError:
            continue
    return trusted


def classify_ip_comment(ip_value, trusted_networks):
    if not ip_value or str(ip_value).strip() in ["", "-", "No disponible"]:
        return "IP sin dato"

    try:
        ip_obj = ipaddress.ip_address(str(ip_value).strip())
    except ValueError:
        return "IP con formato invalido"

    for network in trusted_networks:
        if ip_obj in network:
            return "IP conocida de fuente confiable"

    if ip_obj.is_loopback:
        return "IP local del sistema"
    if ip_obj.is_private:
        return "IP interna o conocida"
    if ip_obj.is_link_local:
        return "IP de enlace local"
    if ip_obj.is_multicast:
        return "IP multicast"
    return "IP publica sin clasificar"
def fetch_local_server_info():
    server_ip = "No disponible"
    try:
        server_ip = socket.gethostbyname(socket.gethostname())
    except OSError:
        pass

    return {
        "server_name": socket.gethostname().upper(),
        "hostname": socket.gethostname(),
        "server_ip": server_ip,
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "runtime_user": os.environ.get("USERNAME", "No disponible"),
        "working_dir": os.getcwd(),
        "uptime": "No disponible",
        "data_source": "local",
    }


def fetch_server_info_ssh(host, port, username, password):
    if paramiko is None:
        raise RuntimeError("Paramiko no esta instalado en el entorno actual.")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=host,
        port=port,
        username=username,
        password=password,
        timeout=10,
        look_for_keys=False,
        allow_agent=False,
    )

    def run(command):
        stdin, stdout, stderr = client.exec_command(command, timeout=10)
        output = stdout.read().decode("utf-8", errors="ignore").strip()
        error = stderr.read().decode("utf-8", errors="ignore").strip()
        return output or error or "No disponible"

    try:
        hostname = run("hostname")
        ip_value = run("hostname -I | awk '{print $1}'")
        if not ip_value or ip_value == "No disponible":
            ip_value = run("hostname -i")

        os_name = run("if [ -f /etc/os-release ]; then . /etc/os-release && echo $PRETTY_NAME; else uname -sr; fi")

        return {
            "server_name": hostname.upper() if hostname != "No disponible" else host,
            "hostname": hostname,
            "server_ip": ip_value,
            "os": os_name,
            "architecture": run("uname -m"),
            "python_version": run("python3 --version || python --version"),
            "runtime_user": run("whoami"),
            "working_dir": run("pwd"),
            "uptime": run("uptime -p"),
            "data_source": f"ssh:{host}",
        }
    finally:
        client.close()


def _draw_page_frame(pdf_canvas, generated_at):
    page_w, page_h = letter

    brand_dark = colors.HexColor("#071A2F")
    brand_accent = colors.HexColor("#00FF9D")
    neutral_text = colors.HexColor("#6B7280")

    pdf_canvas.setFillColor(brand_dark)
    pdf_canvas.rect(0, page_h - 74, page_w, 74, stroke=0, fill=1)
    pdf_canvas.setFillColor(brand_accent)
    pdf_canvas.rect(0, page_h - 74, page_w, 4, stroke=0, fill=1)

    logo_x = 40
    logo_y = page_h - 49
    pdf_canvas.setFillColor(brand_accent)
    pdf_canvas.circle(logo_x, logo_y, 10, stroke=0, fill=1)
    pdf_canvas.setFillColor(brand_dark)
    pdf_canvas.circle(logo_x, logo_y, 4, stroke=0, fill=1)

    pdf_canvas.setFillColor(brand_accent)
    pdf_canvas.setFont("Helvetica-Bold", 18)
    pdf_canvas.drawString(56, page_h - 42, "Yankuilotl")

    pdf_canvas.setFillColor(colors.white)
    pdf_canvas.setFont("Helvetica", 9)
    pdf_canvas.drawString(56, page_h - 56, "Reporte Ejecutivo de Seguridad")
    pdf_canvas.drawRightString(page_w - 40, page_h - 56, f"Generado: {generated_at}")

    page_num = pdf_canvas.getPageNumber()
    pdf_canvas.setStrokeColor(colors.HexColor("#D0D7E2"))
    pdf_canvas.line(40, 34, page_w - 40, 34)
    pdf_canvas.setFillColor(neutral_text)
    pdf_canvas.setFont("Helvetica", 8)
    pdf_canvas.drawRightString(page_w - 40, 22, f"Pagina {page_num}")


def _draw_table(pdf_canvas, title, headers, rows, y_start, generated_at):
    left = 40
    table_width = 530
    row_h = 18
    title_h = 20
    header_h = 18
    min_bottom = 56
    col_count = max(1, len(headers))
    col_w = table_width / col_count

    def _trim(text, width):
        max_chars = max(8, int(width / 5.8))
        value = str(text)
        return value if len(value) <= max_chars else value[:max_chars - 3] + "..."

    y = y_start
    if y < 120:
        pdf_canvas.showPage()
        _draw_page_frame(pdf_canvas, generated_at)
        y = 710

    pdf_canvas.setFillColor(colors.HexColor("#071A2F"))
    pdf_canvas.roundRect(left, y - title_h + 2, table_width, title_h, 4, stroke=0, fill=1)
    pdf_canvas.setFillColor(colors.white)
    pdf_canvas.setFont("Helvetica-Bold", 10)
    pdf_canvas.drawString(left + 8, y - 13, title)
    y -= title_h

    pdf_canvas.setFillColor(colors.HexColor("#E9EEF5"))
    pdf_canvas.rect(left, y - header_h + 2, table_width, header_h, stroke=0, fill=1)
    pdf_canvas.setStrokeColor(colors.HexColor("#CAD3E0"))
    pdf_canvas.rect(left, y - header_h + 2, table_width, header_h, stroke=1, fill=0)

    pdf_canvas.setFont("Helvetica-Bold", 9)
    pdf_canvas.setFillColor(colors.HexColor("#1F2937"))
    for i, h in enumerate(headers):
        x = left + i * col_w
        pdf_canvas.drawString(x + 5, y - 11, _trim(h, col_w - 10))
        if i > 0:
            pdf_canvas.line(x, y + 2, x, y - header_h + 2)
    y -= header_h

    pdf_canvas.setFont("Helvetica", 8.5)
    for idx, row in enumerate(rows):
        if y - row_h < min_bottom:
            pdf_canvas.showPage()
            _draw_page_frame(pdf_canvas, generated_at)
            y = 710
            pdf_canvas.setFillColor(colors.HexColor("#071A2F"))
            pdf_canvas.roundRect(left, y - title_h + 2, table_width, title_h, 4, stroke=0, fill=1)
            pdf_canvas.setFillColor(colors.white)
            pdf_canvas.setFont("Helvetica-Bold", 10)
            pdf_canvas.drawString(left + 8, y - 13, title + " (continuacion)")
            y -= title_h
            pdf_canvas.setFillColor(colors.HexColor("#E9EEF5"))
            pdf_canvas.rect(left, y - header_h + 2, table_width, header_h, stroke=0, fill=1)
            pdf_canvas.setStrokeColor(colors.HexColor("#CAD3E0"))
            pdf_canvas.rect(left, y - header_h + 2, table_width, header_h, stroke=1, fill=0)
            pdf_canvas.setFont("Helvetica-Bold", 9)
            pdf_canvas.setFillColor(colors.HexColor("#1F2937"))
            for i, h in enumerate(headers):
                x = left + i * col_w
                pdf_canvas.drawString(x + 5, y - 11, _trim(h, col_w - 10))
                if i > 0:
                    pdf_canvas.line(x, y + 2, x, y - header_h + 2)
            y -= header_h
            pdf_canvas.setFont("Helvetica", 8.5)

        bg = colors.HexColor("#F8FAFC") if idx % 2 == 0 else colors.white
        pdf_canvas.setFillColor(bg)
        pdf_canvas.rect(left, y - row_h + 2, table_width, row_h, stroke=0, fill=1)
        pdf_canvas.setStrokeColor(colors.HexColor("#D8DEE8"))
        pdf_canvas.rect(left, y - row_h + 2, table_width, row_h, stroke=1, fill=0)
        pdf_canvas.setFillColor(colors.HexColor("#111827"))
        for i, cell in enumerate(row):
            x = left + i * col_w
            pdf_canvas.drawString(x + 5, y - 11, _trim(cell, col_w - 10))
            if i > 0:
                pdf_canvas.line(x, y + 2, x, y - row_h + 2)
        y -= row_h

    return y - 12


def _top_value_rows(df, column, label_empty="No disponible", limit=10):
    if df.empty or column not in df.columns:
        return [[label_empty, "-"]]

    values = df[column].dropna().astype(str)
    values = values[values.str.strip() != ""]
    if values.empty:
        return [[label_empty, "-"]]

    return [[k, int(v)] for k, v in values.value_counts().head(limit).items()]


def _top_pair_rows(df, columns, label_empty="No disponible", limit=10):
    if df.empty or any(column not in df.columns for column in columns):
        return [[label_empty, "-", "-"]]

    base = df[list(columns)].dropna()
    if base.empty:
        return [[label_empty, "-", "-"]]

    grouped = base.astype(str).value_counts().head(limit)
    rows = []
    for keys, count in grouped.items():
        if not isinstance(keys, tuple):
            keys = (keys,)
        rows.append([*keys, int(count)])

    return rows or [[label_empty, "-", "-"]]


def _wrap_text_lines(text, max_chars=72):
    words = str(text).split()
    if not words:
        return [""]
    lines = []
    current = words[0]
    for word in words[1:]:
        candidate = f"{current} {word}"
        if len(candidate) <= max_chars:
            current = candidate
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def _estimate_card_height(width, rows):
    height = 54
    max_chars = max(20, int((width - 32) / 5.6))
    for label, value in rows:
        height += 22
        height += len(_wrap_text_lines(value, max_chars=max_chars)) * 12
        height += 8
    return max(height + 12, 120)


def _draw_card(pdf_canvas, x, y_top, width, title, rows, value_color=colors.white):
    height = _estimate_card_height(width, rows)
    pdf_canvas.setFillColor(colors.HexColor("#0B1728"))
    pdf_canvas.roundRect(x, y_top - height, width, height, 12, stroke=0, fill=1)
    pdf_canvas.setStrokeColor(colors.HexColor("#132B45"))
    pdf_canvas.roundRect(x, y_top - height, width, height, 12, stroke=1, fill=0)
    pdf_canvas.setFillColor(colors.white)
    pdf_canvas.setFont("Helvetica-Bold", 12)
    pdf_canvas.drawString(x + 16, y_top - 26, title)
    cursor_y = y_top - 46
    max_chars = max(20, int((width - 32) / 5.6))
    for label, value in rows:
        pdf_canvas.setFillColor(colors.HexColor("#C5D3E1"))
        pdf_canvas.setFont("Helvetica-Bold", 9)
        pdf_canvas.drawString(x + 16, cursor_y, str(label))
        cursor_y -= 14
        pdf_canvas.setFillColor(value_color)
        pdf_canvas.setFont("Helvetica", 10)
        for line in _wrap_text_lines(value, max_chars=max_chars):
            pdf_canvas.drawString(x + 16, cursor_y, line[:120])
            cursor_y -= 12
        cursor_y -= 8
    return y_top - height


def _draw_analysis_block(pdf_canvas, title, lines, y_start, generated_at):
    wrapped_lines = []
    for line in lines:
        wrapped_lines.extend(_wrap_text_lines(line, max_chars=82))
        wrapped_lines.append("")

    height = max(78 + len(wrapped_lines) * 12, 130)
    if y_start - height < 56:
        pdf_canvas.showPage()
        _draw_page_frame(pdf_canvas, generated_at)
        y_start = 710

    x = 40
    width = 530
    pdf_canvas.setFillColor(colors.HexColor("#0B1728"))
    pdf_canvas.roundRect(x, y_start - height, width, height, 12, stroke=0, fill=1)
    pdf_canvas.setStrokeColor(colors.HexColor("#132B45"))
    pdf_canvas.roundRect(x, y_start - height, width, height, 12, stroke=1, fill=0)
    pdf_canvas.setFillColor(colors.HexColor("#00FF9D"))
    pdf_canvas.setFont("Helvetica-Bold", 12)
    pdf_canvas.drawString(x + 16, y_start - 24, title)
    cursor_y = y_start - 44
    pdf_canvas.setFillColor(colors.white)
    pdf_canvas.setFont("Helvetica", 10)
    for wrapped in wrapped_lines:
        if wrapped:
            pdf_canvas.drawString(x + 16, cursor_y, wrapped[:120])
        cursor_y -= 12
    return y_start - height - 14


def build_pdf_report(suricata_df, crowdsec_df, report_context):
    total_events = len(suricata_df)
    alerts_df = suricata_df[suricata_df["event_type"] == "alert"] if "event_type" in suricata_df else pd.DataFrame()
    alerts_df = filter_ignored_alert_ips(alerts_df, set(report_context.get("ignored_alert_ips", [])))
    alerts_count = len(alerts_df)
    dns_df = suricata_df[suricata_df["event_type"] == "dns"] if "event_type" in suricata_df else pd.DataFrame()
    tls_df = suricata_df[suricata_df["event_type"] == "tls"] if "event_type" in suricata_df else pd.DataFrame()
    http_df = suricata_df[suricata_df["event_type"] == "http"] if "event_type" in suricata_df else pd.DataFrame()
    unique_ips = suricata_df["src_ip"].nunique() if "src_ip" in suricata_df else 0
    event_types = suricata_df["event_type"].nunique() if "event_type" in suricata_df else 0
    crowdsec_alerts = len(crowdsec_df)

    suspicious_ips = 0
    if "src_ip" in suricata_df:
        traffic_by_ip = suricata_df["src_ip"].value_counts()
        suspicious_ips = int((traffic_by_ip > 100).sum())

    status_text = "Estable"
    if report_context["risk_level"] == "ALTO":
        status_text = "Con actividad de riesgo alta"
    elif report_context["risk_level"] == "MEDIO":
        status_text = "Con actividad sospechosa moderada"

    top_signature = "No disponible"
    if not alerts_df.empty and "signature" in alerts_df.columns:
        top_signature = str(alerts_df["signature"].value_counts().idxmax())

    summary_rows = [
        ["Alcance del reporte", report_context["report_scope"]],
        ["Nivel de riesgo", report_context["risk_level"]],
        ["Estado del sistema", status_text],
        ["Eventos analizados", total_events],
        ["Alertas IDS", alerts_count],
        ["IPs unicas", unique_ips],
        ["Tipos de evento", event_types],
        ["Alertas CrowdSec", crowdsec_alerts],
        ["IPs con trafico alto", suspicious_ips],
    ]

    event_rows = [["No disponible", "-"]]
    if "event_type" in suricata_df and not suricata_df.empty:
        event_rows = [[k, int(v)] for k, v in suricata_df["event_type"].value_counts().head(8).items()]

    ip_rows = [["No disponible", "-"]]
    if "src_ip" in suricata_df and not suricata_df.empty:
        ip_rows = [[k, int(v)] for k, v in suricata_df["src_ip"].value_counts().head(8).items()]

    dns_rows = _top_pair_rows(dns_df, ["dns_rrname", "dns_rrtype"], "Sin dominios DNS", limit=10)
    tls_rows = _top_pair_rows(tls_df, ["tls_sni", "tls_version"], "Sin SNI TLS", limit=10)
    http_rows = _top_pair_rows(http_df, ["http_hostname", "http_method"], "Sin hosts HTTP", limit=10)
    http_status_rows = _top_value_rows(http_df, "http_status", "Sin codigos HTTP", limit=8)

    server_rows = [
        ["Servidor", report_context["server_name"]],
        ["Hostname", report_context["hostname"]],
        ["IP del servidor", report_context["server_ip"]],
        ["Sistema operativo", report_context["os"]],
        ["Arquitectura", report_context["architecture"]],
        ["Version Python", report_context["python_version"]],
        ["Usuario runtime", report_context["runtime_user"]],
        ["Uptime", report_context["uptime"]],
        ["Origen de datos", report_context["data_source"]],
        ["Patron de logs", report_context["log_pattern"]],
        ["Archivos procesados", report_context["source_file_count"]],
        ["Patron CrowdSec", report_context["crowdsec_pattern"]],
        ["Archivos CrowdSec", report_context["crowdsec_file_count"]],
        ["Directorio de ejecucion", report_context["working_dir"]],
    ]

    ids_rows = [["Sin alertas", "-", "-", "-"]]
    if not alerts_df.empty:
        ids_rows = []
        cols = [c for c in ["timestamp", "src_ip", "severity", "signature"] if c in alerts_df.columns]
        rows = alerts_df.sort_values("timestamp", ascending=False).head(10)[cols].fillna("-")
        for _, row in rows.iterrows():
            ids_rows.append([
                row["timestamp"] if "timestamp" in cols else "-",
                row["src_ip"] if "src_ip" in cols else "-",
                row["severity"] if "severity" in cols else "-",
                row["signature"] if "signature" in cols else "-",
            ])

    crowd_rows = [["Sin alertas", "-", "-"]]
    if not crowdsec_df.empty:
        crowd_rows = []
        cols = [c for c in ["timestamp", "ip", "scenario"] if c in crowdsec_df.columns]
        base = crowdsec_df.fillna("-")
        if "timestamp" in base.columns:
            base = base.sort_values("timestamp", ascending=False)
        rows = base.head(10)[cols]
        for _, row in rows.iterrows():
            crowd_rows.append([
                row["timestamp"] if "timestamp" in cols else "-",
                row["ip"] if "ip" in cols else "-",
                row["scenario"] if "scenario" in cols else "-",
            ])

    analysis_lines = [
        f"Durante el periodo analizado se procesaron {total_events} eventos y el nivel de riesgo general se clasifico como {report_context['risk_level']}.",
        f"La informacion del servidor fue obtenida desde {report_context['data_source']}.",
    ]
    if alerts_count > 0:
        analysis_lines.append(f"Se identificaron {alerts_count} alertas IDS. La firma mas repetida fue: {top_signature}.")
    else:
        analysis_lines.append("No se identificaron alertas IDS durante el periodo analizado.")
    if not dns_df.empty:
        analysis_lines.append(f"El trafico DNS concentro {len(dns_df)} eventos; en el reporte se muestran solo los dominios mas frecuentes para evitar ruido operativo.")
    if not tls_df.empty:
        analysis_lines.append(f"El trafico TLS concentro {len(tls_df)} eventos; los SNI mas repetidos ayudan a validar si la comunicacion corresponde a servicios esperados.")
    if not http_df.empty:
        analysis_lines.append(f"El trafico HTTP concentro {len(http_df)} eventos; se resumen hosts, metodos y codigos para detectar patrones sin listar cada solicitud.")
    if suspicious_ips > 0:
        analysis_lines.append(f"Se observaron {suspicious_ips} direcciones IP con volumen de trafico superior al umbral definido, lo que sugiere revisar actividad anomala o picos operativos.")
    if crowdsec_alerts > 0:
        analysis_lines.append(f"CrowdSec aporto {crowdsec_alerts} registros adicionales, utiles para correlacion y validacion de comportamiento sospechoso.")
    else:
        analysis_lines.append("No hubo eventos correlacionados desde CrowdSec en este corte.")

    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    pdf.setTitle(report_context["report_id"])
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _draw_page_frame(pdf, generated_at)

    pdf.setFillColor(colors.HexColor("#C5D3E1"))
    pdf.setFont("Helvetica", 10)
    note_lines = _wrap_text_lines(f"Nota importante: {report_context['timezone_note']}", max_chars=95)
    note_y = 700
    for line in note_lines:
        pdf.drawString(40, note_y, line)
        note_y -= 12

    left_rows = [
        ["Documento", report_context["report_id"]],
        ["Version", report_context["report_version"]],
        ["Servidor", report_context["server_name"]],
        ["Area responsable", report_context["department"]],
        ["Fecha de emision", f"{report_context['location']} a {datetime.now().strftime('%d/%m/%Y')}"]
    ]
    right_rows = [
        ["Estado del sistema", status_text],
        ["Alcance", report_context["report_scope"]],
        ["Periodo analizado", f"{report_context['period_start']} a {report_context['period_end']}"],
        ["Registros analizados", str(report_context["records_analyzed"])],
        ["Riesgo general", report_context["risk_level"]],
    ]
    left_bottom = _draw_card(pdf, 40, 660, 360, "Resumen del reporte", left_rows, value_color=colors.white)
    right_bottom = _draw_card(pdf, 415, 660, 155, "Estado general", right_rows, value_color=colors.HexColor("#00FF9D"))

    y = min(left_bottom, right_bottom) - 16
    y = _draw_table(pdf, "Resumen Ejecutivo", ["Indicador", "Valor"], summary_rows, y, generated_at)
    y = _draw_table(pdf, "Informacion general del servidor", ["Campo", "Valor"], server_rows, y, generated_at)
    y = _draw_table(pdf, "Eventos mas frecuentes", ["Tipo", "Cantidad"], event_rows, y, generated_at)
    y = _draw_table(pdf, "IPs mas activas", ["IP", "Eventos"], ip_rows, y, generated_at)
    y = _draw_table(pdf, "Resumen DNS", ["Dominio", "Tipo", "Eventos"], dns_rows, y, generated_at)
    y = _draw_table(pdf, "Resumen TLS", ["SNI", "Version", "Eventos"], tls_rows, y, generated_at)
    y = _draw_table(pdf, "Resumen HTTP", ["Host", "Metodo", "Eventos"], http_rows, y, generated_at)
    y = _draw_table(pdf, "Codigos HTTP", ["Codigo", "Eventos"], http_status_rows, y, generated_at)
    y = _draw_table(pdf, "Hallazgos recientes IDS", ["Fecha", "IP", "Severidad", "Detalle"], ids_rows, y, generated_at)
    y = _draw_table(pdf, "Hallazgos recientes CrowdSec", ["Fecha", "IP", "Escenario"], crowd_rows, y, generated_at)
    _draw_analysis_block(pdf, "Analisis basico", analysis_lines, y, generated_at)

    pdf.save()
    buffer.seek(0)
    return buffer.getvalue()

if suricata.empty:
    st.warning("No se encontraron eventos en los logs de Suricata. Puedes configurar una fuente SSH en el sidebar.")

# -------------------
# FILTROS SIDEBAR
# -------------------

st.sidebar.title("Filtros")
st.sidebar.caption("Refina la vista para investigacion operativa")

event_filter = st.sidebar.selectbox(
    "Tipo de evento",
    ["Todos"] + sorted(suricata["event_type"].dropna().unique())
)

date_range = st.sidebar.date_input(
    "Rango de fechas",
    []
)
report_scope = st.sidebar.selectbox(
    "Alcance del reporte",
    ["Manual", "Diario", "Semanal", "Quincenal", "Mensual"],
    index=0,
)
report_anchor_date = st.sidebar.date_input("Fecha base del reporte", datetime.now().date())

severity_filter = []
if "severity" in suricata.columns:
    severity_series = pd.to_numeric(suricata["severity"], errors="coerce").dropna()
    severity_values = sorted([int(s) for s in severity_series.unique()])
    severity_filter = st.sidebar.multiselect(
        "Severidad",
        severity_values,
        default=[]
    )

ip_query = st.sidebar.text_input("Buscar por IP origen", "").strip()
text_query = st.sidebar.text_input("Buscar en firma/detalle", "").strip()

st.sidebar.divider()
st.sidebar.subheader("Datos del reporte")
report_id = st.sidebar.text_input("ID del reporte", f"REP-INF-{socket.gethostname().upper()}-{datetime.now().strftime('%Y-%m')}")
report_version = st.sidebar.text_input("Version", "1.0")
report_server_name = st.sidebar.text_input("Servidor", socket.gethostname().upper())
report_department = st.sidebar.text_input("Area responsable", "Departamento de Infraestructura TI")
report_location = st.sidebar.text_input("Ciudad de emision", "Heroica Puebla de Zaragoza")
report_timezone_note = st.sidebar.text_input(
    "Nota de horario",
    "Las horas mostradas en este reporte pueden requerir conversion a la zona horaria local del servidor."
)
trusted_sources_input = st.sidebar.text_area(
    "Fuentes confiables (IPs o CIDR)",
    "127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,168.63.129.16/24",
    help="Agrega IPs o redes separadas por coma para marcarlas como conocidas o confiables."
)

st.sidebar.divider()
st.sidebar.subheader("Configuracion SSH")
use_ssh_server_info = st.sidebar.checkbox("Tomar informacion del servidor por SSH", value=False)
ssh_host = st.sidebar.text_input("Host SSH", report_server_name if report_server_name else "")
ssh_port = st.sidebar.number_input("Puerto SSH", min_value=1, max_value=65535, value=22, step=1)
ssh_user = st.sidebar.text_input("Usuario SSH", "")
ssh_password = st.sidebar.text_input("Password SSH", "", type="password")
use_ssh_logs = st.sidebar.checkbox("Leer logs por SSH", value=data_config.get("source_type") == "ssh")
selected_year = st.sidebar.number_input("Anio de logs", min_value=2020, max_value=2100, value=datetime.now().year, step=1)
selected_month = st.sidebar.number_input("Mes de logs", min_value=1, max_value=12, value=datetime.now().month, step=1)
default_remote_pattern = f"/opt/yankuilotl/logs/suricata/{int(selected_year):04d}/{int(selected_month):02d}/*.json*"
default_crowdsec_pattern = f"/opt/yankuilotl/logs/crowdsec/{int(selected_year):04d}/{int(selected_month):02d}/*.json*"
remote_suricata_pattern = st.sidebar.text_input(
    "Patron remoto Suricata",
    data_config.get("suricata_pattern", default_remote_pattern) if data_config.get("source_type") == "ssh" else default_remote_pattern,
)
remote_crowdsec_pattern = st.sidebar.text_input(
    "Patron remoto CrowdSec",
    data_config.get("crowdsec_pattern", default_crowdsec_pattern) if data_config.get("source_type") == "ssh" else default_crowdsec_pattern,
)
max_remote_files = st.sidebar.number_input("Maximo de archivos remotos", min_value=1, max_value=500, value=int(data_config.get("max_files", 80)), step=1)
max_crowdsec_files = st.sidebar.number_input("Maximo archivos CrowdSec", min_value=1, max_value=500, value=int(data_config.get("max_crowdsec_files", data_config.get("max_files", 80))), step=1)
max_events_total = st.sidebar.number_input(
    "Eventos maximos a cargar",
    min_value=1000,
    max_value=10000000,
    value=int(data_config.get("max_events_total", 2000000)),
    step=50000,
)

col_ssh_load, col_local_load = st.sidebar.columns(2)
with col_ssh_load:
    if st.button("Cargar SSH"):
        if not ssh_host or not ssh_user or not ssh_password or not remote_suricata_pattern:
            st.sidebar.error("Completa host, usuario, password y patron remoto de Suricata.")
        else:
            st.session_state["data_config"] = {
                "source_type": "ssh",
                "host": ssh_host,
                "port": int(ssh_port),
                "username": ssh_user,
                "password": ssh_password,
                "suricata_pattern": remote_suricata_pattern,
                "crowdsec_pattern": remote_crowdsec_pattern,
                "max_files": int(max_remote_files),
                "max_crowdsec_files": int(max_crowdsec_files),
                "max_events_total": int(max_events_total),
            }
            st.cache_data.clear()
            st.rerun()

with col_local_load:
    if st.button("Usar local"):
        st.session_state["data_config"] = {
            **default_data_config,
            "max_events_total": int(max_events_total),
        }
        st.cache_data.clear()
        st.rerun()

current_source = st.session_state.get("data_config", default_data_config)
st.sidebar.caption(f"Fuente actual: {current_source.get('source_type', 'local')}")
st.sidebar.caption(f"Suricata: {current_source.get('suricata_pattern', 'logs/eve.json')}")
st.sidebar.caption(f"CrowdSec: {current_source.get('crowdsec_pattern', 'logs/crowdsec_alerts.json')}")

if "ssh_server_info" not in st.session_state:
    st.session_state["ssh_server_info"] = None

if use_ssh_server_info:
    if st.sidebar.button("Consultar servidor por SSH"):
        if not ssh_host or not ssh_user or not ssh_password:
            st.sidebar.error("Completa host, usuario y password para consultar por SSH.")
        else:
            try:
                st.session_state["ssh_server_info"] = fetch_server_info_ssh(
                    ssh_host,
                    int(ssh_port),
                    ssh_user,
                    ssh_password,
                )
                st.sidebar.success("Informacion del servidor obtenida por SSH.")
            except Exception as exc:
                st.session_state["ssh_server_info"] = None
                st.sidebar.error(f"No fue posible conectar por SSH: {exc}")

trusted_networks = parse_trusted_sources(trusted_sources_input)

if event_filter != "Todos":
    suricata = suricata[suricata["event_type"] == event_filter]

active_period_label = "Manual"
if len(date_range) == 2:
    active_period_label = "Manual"
    suricata = suricata[
        (suricata["timestamp"].dt.date >= date_range[0]) &
        (suricata["timestamp"].dt.date <= date_range[1])
    ]
elif report_scope != "Manual":
    period_start_date = report_anchor_date
    if report_scope == "Diario":
        period_end_date = period_start_date
    elif report_scope == "Semanal":
        period_end_date = period_start_date + timedelta(days=6)
    elif report_scope == "Quincenal":
        period_end_date = period_start_date + timedelta(days=14)
    else:
        next_month = (period_start_date.replace(day=28) + timedelta(days=4)).replace(day=1)
        period_start_date = period_start_date.replace(day=1)
        period_end_date = next_month - timedelta(days=1)

    active_period_label = report_scope
    suricata = suricata[
        (suricata["timestamp"].dt.date >= period_start_date) &
        (suricata["timestamp"].dt.date <= period_end_date)
    ]

if severity_filter and "severity" in suricata.columns:
    severity_numeric = pd.to_numeric(suricata["severity"], errors="coerce")
    suricata = suricata[severity_numeric.isin(severity_filter)]

if ip_query and "src_ip" in suricata.columns:
    suricata = suricata[suricata["src_ip"].astype(str).str.contains(ip_query, case=False, na=False)]

if text_query:
    text_mask = pd.Series([False] * len(suricata), index=suricata.index)
    searchable_columns = [
        "signature",
        "alert_category",
        "event_type",
        "dns_rrname",
        "tls_sni",
        "http_hostname",
        "http_url",
        "http_user_agent",
    ]
    for column in searchable_columns:
        if column in suricata.columns:
            text_mask = text_mask | suricata[column].astype(str).str.contains(text_query, case=False, na=False)
    suricata = suricata[text_mask]

st.subheader("Resumen de seguridad")

all_alerts = suricata[suricata["event_type"] == "alert"].copy() if "event_type" in suricata.columns else pd.DataFrame()
visible_alerts = all_alerts.copy()
visible_alerts = filter_ignored_alert_ips(visible_alerts, IGNORED_ALERT_IPS)

alerts_count = len(visible_alerts)
unique_ips_count = suricata["src_ip"].nunique() if "src_ip" in suricata.columns else 0
event_types_count = suricata["event_type"].nunique() if "event_type" in suricata.columns else 0

critical_alerts = 0
if not visible_alerts.empty and "severity" in visible_alerts.columns:
    severity_numeric = pd.to_numeric(visible_alerts["severity"], errors="coerce").fillna(99)
    critical_alerts = len(visible_alerts[severity_numeric <= 2])

risk_score = 0
if len(suricata) > 0:
    ratio_alerts = alerts_count / len(suricata)
    risk_score += 2 if ratio_alerts >= 0.30 else 1 if ratio_alerts >= 0.12 else 0
risk_score += 2 if critical_alerts >= 20 else 1 if critical_alerts >= 5 else 0
risk_score += 2 if unique_ips_count >= 200 else 1 if unique_ips_count >= 80 else 0

if risk_score >= 5:
    risk_level = "ALTO"
elif risk_score >= 3:
    risk_level = "MEDIO"
else:
    risk_level = "BAJO"

server_info = fetch_local_server_info()
if use_ssh_server_info and st.session_state.get("ssh_server_info"):
    server_info = st.session_state["ssh_server_info"]

if suricata.attrs.get("data_source"):
    server_info["data_source"] = suricata.attrs.get("data_source")

period_start = "No disponible"
period_end = "No disponible"
if "timestamp" in suricata.columns and not suricata.empty:
    period_start = str(suricata["timestamp"].min())
    period_end = str(suricata["timestamp"].max())

report_context = {
    "report_id": report_id,
    "report_version": report_version,
    "server_name": report_server_name or server_info["server_name"],
    "department": report_department,
    "location": report_location,
    "timezone_note": report_timezone_note,
    "report_scope": active_period_label,
    "risk_level": risk_level,
    "records_analyzed": len(suricata),
    "period_start": period_start,
    "period_end": period_end,
    "hostname": server_info["hostname"],
    "server_ip": server_info["server_ip"],
    "os": server_info["os"],
    "architecture": server_info["architecture"],
    "python_version": server_info["python_version"],
    "runtime_user": server_info["runtime_user"],
    "working_dir": server_info["working_dir"],
    "uptime": server_info["uptime"],
    "data_source": server_info["data_source"],
    "log_pattern": data_config.get("suricata_pattern", "logs/eve.json"),
    "source_file_count": len(suricata.attrs.get("source_files", [])),
    "crowdsec_pattern": data_config.get("crowdsec_pattern", "logs/crowdsec_alerts.json"),
    "crowdsec_file_count": len(crowdsec.attrs.get("source_files", [])),
    "trusted_networks": trusted_networks,
    "ignored_alert_ips": sorted(IGNORED_ALERT_IPS),
}

col1, col2, col3, col4, col5, col6 = st.columns(6)

col1.metric("Total eventos", len(suricata))
col2.metric("Alertas IDS", alerts_count)
col3.metric("IPs unicas", unique_ips_count)
col4.metric("Tipos de evento", event_types_count)
col5.metric("Alertas criticas", critical_alerts)
col6.metric("Riesgo general", risk_level)

st.divider()

# -------------------
# NAVEGACIÃ“N
# -------------------

tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
    "Overview",
    "Tipos de trafico",
    "Ataques",
    "CrowdSec",
    "Analitica avanzada",
    "Reportes",
    "Mini juego"
])

# ====================
# TAB 1 OVERVIEW
# ====================

with tab1:

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("Eventos por dia")

        events_day = suricata.groupby(
            suricata["timestamp"].dt.date
        ).size()

        fig = px.line(
            events_day,
            labels={"value":"Eventos","index":"Fecha"}
        )

        st.plotly_chart(style_figure(fig), width="stretch")

    with col2:

        st.subheader("Top IP origen")

        top_ips = suricata["src_ip"].value_counts().head(10)
        df_top_ips = top_ips.rename_axis("IP").reset_index(name="Eventos")

        fig_ips = px.bar(
            df_top_ips,
            x="IP",
            y="Eventos"
        )

        st.plotly_chart(style_figure(fig_ips), width="stretch")

# ====================
# TAB 2 TIPOS DE TRÃFICO
# ====================

with tab2:

    st.subheader("Distribucion de eventos")

    event_types = suricata["event_type"].value_counts()
    df_event_types = event_types.rename_axis("Tipo de evento").reset_index(name="Cantidad")

    fig_events = px.pie(
        values=event_types.values,
        names=event_types.index
    )

    st.plotly_chart(style_figure(fig_events), width="stretch")

    st.subheader("Eventos por tipo")

    fig_bar = px.bar(
        df_event_types,
        x="Tipo de evento",
        y="Cantidad"
    )

    st.plotly_chart(style_figure(fig_bar), width="stretch")

    st.divider()
    st.subheader("Resumen por protocolo")

    proto_col1, proto_col2, proto_col3 = st.columns(3)

    with proto_col1:
        st.markdown("**DNS mas frecuente**")
        dns_rows = _top_pair_rows(
            suricata[suricata["event_type"] == "dns"] if "event_type" in suricata.columns else pd.DataFrame(),
            ["dns_rrname", "dns_rrtype"],
            "Sin dominios DNS",
            limit=10,
        )
        st.dataframe(pd.DataFrame(dns_rows, columns=["Dominio", "Tipo", "Eventos"]), width="stretch")

    with proto_col2:
        st.markdown("**TLS mas frecuente**")
        tls_rows = _top_pair_rows(
            suricata[suricata["event_type"] == "tls"] if "event_type" in suricata.columns else pd.DataFrame(),
            ["tls_sni", "tls_version"],
            "Sin SNI TLS",
            limit=10,
        )
        st.dataframe(pd.DataFrame(tls_rows, columns=["SNI", "Version", "Eventos"]), width="stretch")

    with proto_col3:
        st.markdown("**HTTP mas frecuente**")
        http_rows = _top_pair_rows(
            suricata[suricata["event_type"] == "http"] if "event_type" in suricata.columns else pd.DataFrame(),
            ["http_hostname", "http_method"],
            "Sin hosts HTTP",
            limit=10,
        )
        st.dataframe(pd.DataFrame(http_rows, columns=["Host", "Metodo", "Eventos"]), width="stretch")

# ====================
# TAB 3 ATAQUES IDS
# ====================

with tab3:

    alerts = visible_alerts.copy()

    if not alerts.empty:

        st.subheader("Top IPs atacantes")

        attackers = alerts["src_ip"].value_counts().head(10)
        df_attackers = attackers.rename_axis("IP atacante").reset_index(name="Cantidad de ataques")

        fig_attackers = px.bar(
            df_attackers,
            x="IP atacante",
            y="Cantidad de ataques"
        )

        st.plotly_chart(style_figure(fig_attackers), width="stretch")

        st.subheader("Distribucion de severidad")

        severity = alerts["severity"].value_counts().sort_index()
        df_severity = severity.rename_axis("Severidad").reset_index(name="Alertas")

        fig_severity = px.bar(
            df_severity,
            x="Severidad",
            y="Alertas"
        )

        st.plotly_chart(style_figure(fig_severity), width="stretch")

        st.subheader("Deteccion de posible Port Scanning")

        if "dest_port" in suricata.columns:

            port_scan = suricata.groupby("src_ip")["dest_port"].nunique()
            port_scan = port_scan[port_scan > 10].sort_values(ascending=False)

            if not port_scan.empty:

                df_scan = port_scan.reset_index()
                df_scan.columns = ["IP", "Puertos diferentes"]

                fig_scan = px.bar(
                    df_scan,
                    x="IP",
                    y="Puertos diferentes"
                )

                st.plotly_chart(style_figure(fig_scan), width="stretch")

            else:
                st.info("No se detectaron posibles escaneos de puertos")

        st.subheader("Posible trafico anomalo (DDoS o flooding)")

        traffic = suricata["src_ip"].value_counts()
        suspicious = traffic[traffic > 100]

        if not suspicious.empty:

            df_ddos = suspicious.reset_index()
            df_ddos.columns = ["IP", "Eventos"]

            fig_ddos = px.bar(
                df_ddos,
                x="IP",
                y="Eventos"
            )

            st.plotly_chart(style_figure(fig_ddos), width="stretch")

        else:
            st.info("No se detectó tráfico anómalo")

        st.subheader("Top firmas IDS")

        top_rules = alerts["signature"].value_counts().head(10)
        df_top_rules = top_rules.rename_axis("Firma").reset_index(name="Eventos")

        fig_rules = px.bar(
            df_top_rules,
            x="Eventos",
            y="Firma",
            orientation="h"
        )

        st.plotly_chart(style_figure(fig_rules), width="stretch")

        st.subheader("Eventos de ataque recientes")

        st.dataframe(
            alerts.sort_values(
                "timestamp",
                ascending=False
            ).head(50),
            width="stretch"
        )

    else:
        st.info("No se detectaron alertas IDS")

# ====================
# TAB 4 CROWDSEC
# ====================

with tab4:

    if not crowdsec.empty:

        col1, col2, col3 = st.columns(3)

        col1.metric("Alertas CrowdSec", len(crowdsec))
        col2.metric("IPs atacantes", crowdsec["ip"].nunique())
        col3.metric("Escenarios", crowdsec["scenario"].nunique())

        st.divider()

        st.subheader("Top IPs atacantes")

        top_ips = crowdsec["ip"].value_counts().head(10)

        df_ips = top_ips.reset_index()
        df_ips.columns = ["IP", "Alertas"]

        fig_ips = px.bar(
            df_ips,
            x="IP",
            y="Alertas"
        )

        st.plotly_chart(style_figure(fig_ips), width="stretch")

        st.subheader("Escenarios detectados")

        scenarios = crowdsec["scenario"].value_counts()

        df_scen = scenarios.reset_index()
        df_scen.columns = ["Escenario", "Eventos"]

        fig = px.bar(
            df_scen,
            x="Escenario",
            y="Eventos"
        )

        st.plotly_chart(style_figure(fig), width="stretch")

        if "country" in crowdsec.columns:

            st.subheader("Paises de origen")

            countries = crowdsec["country"].value_counts().head(10)

            df_countries = countries.reset_index()
            df_countries.columns = ["Pais", "Ataques"]

            fig_country = px.bar(
                df_countries,
                x="Pais",
                y="Ataques"
            )

            st.plotly_chart(style_figure(fig_country), width="stretch")

        st.subheader("Correlación Suricata + CrowdSec")

        correlated = suricata.merge(
            crowdsec,
            left_on="src_ip",
            right_on="ip",
            how="inner"
        )

        st.dataframe(correlated.head(30), width="stretch")

    else:
        st.info("No hay datos de CrowdSec")

# ====================
# TAB 5 ANALITICA
# ====================

with tab5:

    st.subheader("Analitica avanzada")

    col_a, col_b = st.columns(2)

    with col_a:
        st.markdown("**Actividad por hora**")
        if "timestamp" in suricata.columns:
            hourly_events = suricata.groupby(suricata["timestamp"].dt.hour).size().reindex(range(24), fill_value=0)
            df_hourly_events = hourly_events.rename_axis("Hora").reset_index(name="Eventos")
            fig_hour = px.bar(
                df_hourly_events,
                x="Hora",
                y="Eventos"
            )
            st.plotly_chart(style_figure(fig_hour), width="stretch")
        else:
            st.info("No hay columna de tiempo disponible")

    with col_b:
        st.markdown("**Puertos destino mas atacados**")
        if "dest_port" in suricata.columns:
            top_ports = suricata["dest_port"].value_counts().head(15)
            df_top_ports = top_ports.rename_axis("Puerto").reset_index(name="Eventos")
            df_top_ports["Puerto"] = df_top_ports["Puerto"].astype(str)
            fig_ports = px.bar(
                df_top_ports,
                x="Puerto",
                y="Eventos"
            )
            st.plotly_chart(style_figure(fig_ports), width="stretch")
        else:
            st.info("No hay datos de puertos destino")

    st.subheader("Detecciones de comportamiento")

    if "timestamp" in suricata.columns and "src_ip" in suricata.columns and not suricata.empty:
        last_ts = suricata["timestamp"].max()
        recent_window = suricata[suricata["timestamp"] >= (last_ts - pd.Timedelta(hours=24))]
        prev_window = suricata[(suricata["timestamp"] < (last_ts - pd.Timedelta(hours=24))) & (suricata["timestamp"] >= (last_ts - pd.Timedelta(hours=48)))]

        recent_ips = set(recent_window["src_ip"].dropna().unique())
        prev_ips = set(prev_window["src_ip"].dropna().unique())
        new_ips = sorted(list(recent_ips - prev_ips))

        col_c1, col_c2 = st.columns(2)
        col_c1.metric("IPs nuevas (24h)", len(new_ips))
        col_c2.metric("Eventos ultimas 24h", len(recent_window))

        if new_ips:
            st.dataframe(pd.DataFrame({"ip_nueva": new_ips}).head(100), width="stretch")
        else:
            st.success("No se detectaron IPs nuevas respecto a la ventana anterior")

    st.subheader("Vista operativa (ultimos eventos)")
    cols_available = [
        c for c in [
            "timestamp",
            "event_type",
            "src_ip",
            "dest_ip",
            "dest_port",
            "severity",
            "signature",
            "alert_category",
            "dns_rrname",
            "dns_rrtype",
            "tls_sni",
            "tls_version",
            "http_hostname",
            "http_method",
            "http_status",
            "http_url",
        ] if c in suricata.columns
    ]
    if cols_available:
        ops_df = suricata.copy()
        if "timestamp" in ops_df.columns:
            ops_df = ops_df.sort_values("timestamp", ascending=False)
        st.dataframe(
            ops_df[cols_available].head(200),
            width="stretch"
        )

# ====================
# TAB 6 REPORTES
# ====================

with tab6:

    st.subheader("Exportar reporte")
    st.caption("Las descargas respetan los filtros activos del dashboard")

    csv = suricata.to_csv(index=False).encode("utf-8")
    json_data = suricata.to_json(orient="records", date_format="iso", force_ascii=False, indent=2).encode("utf-8")

    col_r1, col_r2, col_r3 = st.columns(3)

    with col_r1:
        st.download_button(
            label="Descargar CSV",
            data=csv,
            file_name="security_report.csv",
            mime="text/csv"
        )

    with col_r2:
        pdf_bytes = build_pdf_report(suricata, crowdsec, report_context)
        st.download_button(
            label="Descargar PDF",
            data=pdf_bytes,
            file_name="security_report.pdf",
            mime="application/pdf"
        )

    with col_r3:
        st.download_button(
            label="Descargar JSON",
            data=json_data,
            file_name="security_report.json",
            mime="application/json"
        )

    if not crowdsec.empty:
        crowdsec_csv = crowdsec.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="Descargar CrowdSec CSV",
            data=crowdsec_csv,
            file_name="crowdsec_report.csv",
            mime="text/csv"
        )

    st.subheader("Resumen ejecutivo rapido")
    st.markdown(
        f"""
        - Eventos filtrados: **{len(suricata)}**
        - Alertas IDS: **{len(suricata[suricata['event_type'] == 'alert']) if 'event_type' in suricata.columns else 0}**
        - IPs unicas: **{suricata['src_ip'].nunique() if 'src_ip' in suricata.columns else 0}**
        - Registros CrowdSec: **{len(crowdsec)}**
        """
    )
# ====================
# TAB 7 MINI JUEGO
# ====================

with tab7:

    st.subheader("Juego de la viborita")
    st.caption("Usa las flechas del teclado o WASD para mover la vibora.")

    components.html(
        """
        <div style="background:#0B1728;border:1px solid #1E3550;border-radius:16px;padding:18px;max-width:620px;margin:0 auto;font-family:Arial,sans-serif;color:#E6F1FF;">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
                <div>
                    <div style="font-size:22px;font-weight:700;color:#00FF9D;">Viborita</div>
                    <div style="font-size:13px;color:#9FB3C8;">Presiona Reiniciar si pierdes</div>
                </div>
                <button id="restart-btn" style="background:#071A2F;color:#00FF9D;border:1px solid #00FF9D;border-radius:10px;padding:8px 14px;cursor:pointer;">Reiniciar</button>
            </div>
            <div style="display:flex;justify-content:space-between;margin-bottom:8px;font-size:14px;">
                <span>Puntaje: <strong id="score">0</strong></span>
                <span>Record local: <strong id="best">0</strong></span>
            </div>
            <canvas id="snake-game" width="560" height="360" style="width:100%;background:linear-gradient(180deg,#081221 0%,#102136 100%);border-radius:14px;border:1px solid #18314A;"></canvas>
        </div>
        <script>
            const canvas = document.getElementById('snake-game');
            const ctx = canvas.getContext('2d');
            const scoreEl = document.getElementById('score');
            const bestEl = document.getElementById('best');
            const restartBtn = document.getElementById('restart-btn');
            const grid = 20;
            const tileCountX = canvas.width / grid;
            const tileCountY = canvas.height / grid;
            let snake, direction, food, score, best, gameLoop, locked;

            function resetGame() {
                snake = [{x: 8, y: 8}, {x: 7, y: 8}, {x: 6, y: 8}];
                direction = {x: 1, y: 0};
                food = randomFood();
                score = 0;
                locked = false;
                scoreEl.textContent = score;
                best = Number(localStorage.getItem('snake-best') || 0);
                bestEl.textContent = best;
            }

            function randomFood() {
                let candidate;
                do {
                    candidate = {
                        x: Math.floor(Math.random() * tileCountX),
                        y: Math.floor(Math.random() * tileCountY)
                    };
                } while (snake && snake.some(part => part.x === candidate.x && part.y === candidate.y));
                return candidate;
            }

            function drawCell(x, y, color, radius = 4) {
                ctx.fillStyle = color;
                ctx.beginPath();
                ctx.roundRect(x * grid + 2, y * grid + 2, grid - 4, grid - 4, radius);
                ctx.fill();
            }

            function endGame() {
                clearInterval(gameLoop);
                ctx.fillStyle = 'rgba(3, 10, 20, 0.7)';
                ctx.fillRect(0, 0, canvas.width, canvas.height);
                ctx.fillStyle = '#E6F1FF';
                ctx.font = 'bold 28px Arial';
                ctx.fillText('Perdiste', canvas.width / 2 - 58, canvas.height / 2 - 6);
                ctx.font = '16px Arial';
                ctx.fillStyle = '#00FF9D';
                ctx.fillText('Presiona Reiniciar para jugar otra vez', canvas.width / 2 - 132, canvas.height / 2 + 24);
            }

            function tick() {
                const head = {x: snake[0].x + direction.x, y: snake[0].y + direction.y};

                if (head.x < 0 || head.y < 0 || head.x >= tileCountX || head.y >= tileCountY) {
                    endGame();
                    return;
                }

                if (snake.some(part => part.x === head.x && part.y === head.y)) {
                    endGame();
                    return;
                }

                snake.unshift(head);

                if (head.x === food.x && head.y === food.y) {
                    score += 1;
                    scoreEl.textContent = score;
                    if (score > best) {
                        best = score;
                        bestEl.textContent = best;
                        localStorage.setItem('snake-best', best);
                    }
                    food = randomFood();
                } else {
                    snake.pop();
                }

                ctx.clearRect(0, 0, canvas.width, canvas.height);

                for (let x = 0; x < tileCountX; x++) {
                    for (let y = 0; y < tileCountY; y++) {
                        ctx.fillStyle = (x + y) % 2 === 0 ? '#0C1A2C' : '#0E1F34';
                        ctx.fillRect(x * grid, y * grid, grid, grid);
                    }
                }

                drawCell(food.x, food.y, '#F59E0B', 8);
                snake.forEach((part, index) => {
                    drawCell(part.x, part.y, index === 0 ? '#00FF9D' : '#22D3EE', 6);
                });

                locked = false;
            }

            function startGame() {
                clearInterval(gameLoop);
                resetGame();
                tick();
                gameLoop = setInterval(tick, 115);
            }

            window.addEventListener('keydown', (event) => {
                if (locked) return;
                const key = event.key.toLowerCase();
                if ((key === 'arrowup' || key === 'w') && direction.y !== 1) { direction = {x: 0, y: -1}; locked = true; }
                if ((key === 'arrowdown' || key === 's') && direction.y !== -1) { direction = {x: 0, y: 1}; locked = true; }
                if ((key === 'arrowleft' || key === 'a') && direction.x !== 1) { direction = {x: -1, y: 0}; locked = true; }
                if ((key === 'arrowright' || key === 'd') && direction.x !== -1) { direction = {x: 1, y: 0}; locked = true; }
            });

            restartBtn.addEventListener('click', startGame);
            startGame();
        </script>
        """,
        height=520,
    )
