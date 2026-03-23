#!/usr/bin/env python3
import ipaddress
import os
import secrets
import shutil
import base64
from functools import wraps
from collections import defaultdict
from datetime import datetime

import pymysql
from flask import Flask, Response, flash, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash


def load_env(path: str) -> None:
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_env(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", secrets.token_hex(16))

DB_CFG = {
    "host": os.getenv("MYSQL_HOST", "127.0.0.1"),
    "port": int(os.getenv("MYSQL_PORT", "3306")),
    "user": os.getenv("MYSQL_USER", "wireguard"),
    "password": os.getenv("MYSQL_PASS", "W1r3Gu4rd"),
    "database": os.getenv("MYSQL_DB", "wireguarddb"),
    "cursorclass": pymysql.cursors.DictCursor,
    "autocommit": True,
}

WG_NETWORK = ipaddress.ip_network(os.getenv("WG_NETWORK", "192.168.252.0/22"), strict=False)
DEFAULT_RESERVED = str(next(WG_NETWORK.hosts(), ""))
WG_RESERVED_IPS = {
    ip.strip()
    for ip in os.getenv("WG_RESERVED_IPS", DEFAULT_RESERVED).split(",")
    if ip.strip()
}
DNS_DOMAIN = os.getenv("DNS_DOMAIN", "burff.com")
HOSTS_FILE_PATH = os.getenv("HOSTS_FILE", "/etc/hosts")
DNSMASQ_FILE_PATH = os.getenv("DNS_RECORDS_FILE", os.path.normpath(os.path.join(BASE_DIR, "..", "dev", "dnsmasq.hosts")))
BACKUP_DIR = os.getenv("DNS_BACKUP_DIR", os.path.normpath(os.path.join(BASE_DIR, "..", "backups", "dns")))
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "gitis")
ADMIN_PASSWORD_HASH = os.getenv(
    "ADMIN_PASSWORD_HASH",
    "scrypt:32768:8:1$3zSpWA7XucmPk3yB$eab6979b2d122e43b83d10a35b35e31e90e2c2e799ae79d1ae0272d91b1e146bc6760356dc325f5d99d02bc32f8f8128e18c4474c355ccba507a076e00aff269",
)


def db_conn():
    return pymysql.connect(**DB_CFG)


def is_authenticated() -> bool:
    return bool(session.get("authenticated"))


def safe_next_url() -> str:
    next_url = request.args.get("next", "") or request.form.get("next", "")
    if next_url.startswith("/") and not next_url.startswith("//"):
        return next_url
    return url_for("index")


@app.before_request
def require_login():
    allowed_endpoints = {"login", "static"}
    endpoint = request.endpoint or ""

    if endpoint in allowed_endpoints:
        return None

    if is_authenticated():
        return None

    return redirect(url_for("login", next=request.path))


def valid_ip_in_pool(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        ip in WG_NETWORK
        and ip not in (WG_NETWORK.network_address, WG_NETWORK.broadcast_address)
        and str(ip) not in WG_RESERVED_IPS
    )


def get_used_ips() -> set[str]:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT ip FROM wgtable")
            rows = cur.fetchall()
    used = set()
    for row in rows:
        ip = row["ip"].strip()
        if valid_ip_in_pool(ip):
            used.add(ip)
    return used


def first_free_ip() -> str | None:
    used = get_used_ips()
    for ip in WG_NETWORK.hosts():
        candidate = str(ip)
        if candidate in WG_RESERVED_IPS:
            continue
        if candidate not in used:
            return candidate
    return None


def parse_name_records(path: str, source: str) -> tuple[list[dict], list[str]]:
    records: list[dict] = []
    warnings: list[str] = []

    if not os.path.exists(path):
        warnings.append(f"{source}: archivo no encontrado ({path})")
        return records, warnings

    try:
        with open(path, "r", encoding="utf-8") as f:
            for line_no, raw in enumerate(f, start=1):
                stripped = raw.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                payload = raw.split("#", 1)[0].strip()
                if not payload:
                    continue

                parts = payload.split()
                if len(parts) < 2:
                    warnings.append(f"{source}:{line_no} linea invalida (sin host)")
                    continue

                ip = parts[0].strip()
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    warnings.append(f"{source}:{line_no} IP invalida '{ip}'")
                    continue

                for host in parts[1:]:
                    host_name = host.strip().lower()
                    if not host_name:
                        continue
                    records.append(
                        {
                            "ip": ip,
                            "host": host_name,
                            "source": source,
                            "line": line_no,
                        }
                    )
    except OSError as exc:
        warnings.append(f"{source}: no se pudo leer {path}: {exc}")

    return records, warnings


def analyze_cross_conflicts(records: list[dict]) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    host_map: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    ip_map: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))

    for rec in records:
        host_map[rec["host"]][rec["source"]].add(rec["ip"])
        ip_map[rec["ip"]][rec["source"]].add(rec["host"])

    host_conflicts: list[dict] = []
    ip_conflicts: list[dict] = []
    host_internal: list[dict] = []
    ip_internal: list[dict] = []

    for host, by_source in sorted(host_map.items()):
        hosts_ips = by_source.get("hosts", set())
        dns_ips = by_source.get("dnsmasq", set())

        if hosts_ips and dns_ips and hosts_ips != dns_ips:
            host_conflicts.append(
                {
                    "host": host,
                    "hosts_ips": sorted(hosts_ips),
                    "dnsmasq_ips": sorted(dns_ips),
                }
            )

        for source_name, ips in by_source.items():
            if len(ips) > 1:
                host_internal.append(
                    {
                        "host": host,
                        "source": source_name,
                        "ips": sorted(ips),
                    }
                )

    for ip, by_source in sorted(
        ip_map.items(),
        key=lambda item: (ipaddress.ip_address(item[0]).version, int(ipaddress.ip_address(item[0]))),
    ):
        hosts_hosts = by_source.get("hosts", set())
        dns_hosts = by_source.get("dnsmasq", set())

        if hosts_hosts and dns_hosts and hosts_hosts != dns_hosts:
            ip_conflicts.append(
                {
                    "ip": ip,
                    "hosts_names": sorted(hosts_hosts),
                    "dnsmasq_names": sorted(dns_hosts),
                }
            )

        for source_name, names in by_source.items():
            if len(names) > 1:
                ip_internal.append(
                    {
                        "ip": ip,
                        "source": source_name,
                        "hosts": sorted(names),
                    }
                )

    return host_conflicts, ip_conflicts, host_internal, ip_internal


def read_text_file(path: str, source: str) -> tuple[str, list[str]]:
    warnings: list[str] = []
    if not os.path.exists(path):
        warnings.append(f"{source}: archivo no encontrado ({path})")
        return "", warnings
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read(), warnings
    except OSError as exc:
        warnings.append(f"{source}: no se pudo leer {path}: {exc}")
        return "", warnings


def backup_and_write(path: str, content: str, source: str) -> str:
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = os.path.basename(path).replace("/", "_") or source
    backup_path = os.path.join(BACKUP_DIR, f"{source}-{base}-{stamp}.bak")

    if os.path.exists(path):
        shutil.copy2(path, backup_path)
    else:
        with open(backup_path, "w", encoding="utf-8") as f:
            f.write(f"# archivo inexistente al momento del backup: {path}\n")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

    return backup_path


def conf_path_for_host(host: str) -> str:
    return os.path.normpath(os.path.join(BASE_DIR, "..", "clientesWG", f"{host}.conf"))


def _is_valid_wg_key(raw: str) -> bool:
    try:
        decoded = base64.b64decode(raw.strip(), validate=True)
    except Exception:
        return False
    return len(decoded) == 32


def validate_wg_client_conf(content: str) -> list[str]:
    errors: list[str] = []
    section = ""
    seen_sections: set[str] = set()
    section_keys: dict[str, set[str]] = defaultdict(set)

    lines = content.splitlines()
    if not lines:
        return ["Archivo vacio."]

    for line_no, raw in enumerate(lines, start=1):
        body = raw.split("#", 1)[0].strip()
        if not body:
            continue

        if body.startswith("[") and body.endswith("]"):
            section = body[1:-1].strip()
            if section not in ("Interface", "Peer"):
                errors.append(f"Linea {line_no}: seccion no valida '{section}'.")
            seen_sections.add(section)
            continue

        if section not in ("Interface", "Peer"):
            errors.append(f"Linea {line_no}: clave fuera de una seccion valida.")
            continue

        if "=" not in body:
            errors.append(f"Linea {line_no}: formato invalido, falta '='.")
            continue

        key, value = body.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            errors.append(f"Linea {line_no}: clave/valor incompleto.")
            continue

        section_keys[section].add(key)

        if key in ("PrivateKey", "PublicKey") and not _is_valid_wg_key(value):
            errors.append(f"Linea {line_no}: {key} no es una clave WireGuard valida (base64 de 32 bytes).")

        if key == "Address":
            values = [v.strip() for v in value.split(",") if v.strip()]
            if not values:
                errors.append(f"Linea {line_no}: Address vacio.")
            for item in values:
                try:
                    ipaddress.ip_interface(item)
                except ValueError:
                    errors.append(f"Linea {line_no}: Address invalido '{item}'.")

        if key == "AllowedIPs":
            values = [v.strip() for v in value.split(",") if v.strip()]
            if not values:
                errors.append(f"Linea {line_no}: AllowedIPs vacio.")
            for item in values:
                try:
                    ipaddress.ip_network(item, strict=False)
                except ValueError:
                    errors.append(f"Linea {line_no}: AllowedIPs invalido '{item}'.")

        if key == "Endpoint":
            if ":" not in value:
                errors.append(f"Linea {line_no}: Endpoint debe tener formato host:puerto.")
            else:
                port_part = value.rsplit(":", 1)[1].strip()
                if not port_part.isdigit() or not (1 <= int(port_part) <= 65535):
                    errors.append(f"Linea {line_no}: puerto de Endpoint invalido '{port_part}'.")

    required_interface = {"PrivateKey", "Address"}
    required_peer = {"PublicKey", "AllowedIPs", "Endpoint"}

    if "Interface" not in seen_sections:
        errors.append("Falta la seccion [Interface].")
    if "Peer" not in seen_sections:
        errors.append("Falta la seccion [Peer].")

    missing_interface = required_interface - section_keys.get("Interface", set())
    for key in sorted(missing_interface):
        errors.append(f"Falta '{key}' en [Interface].")

    missing_peer = required_peer - section_keys.get("Peer", set())
    for key in sorted(missing_peer):
        errors.append(f"Falta '{key}' en [Peer].")

    return errors


def extract_interface_primary_ip(content: str) -> str | None:
    section = ""
    for raw in content.splitlines():
        body = raw.split("#", 1)[0].strip()
        if not body:
            continue
        if body.startswith("[") and body.endswith("]"):
            section = body[1:-1].strip()
            continue
        if section != "Interface" or "=" not in body:
            continue
        key, value = body.split("=", 1)
        if key.strip() != "Address":
            continue
        values = [v.strip() for v in value.split(",") if v.strip()]
        if not values:
            return None
        try:
            iface = ipaddress.ip_interface(values[0])
        except ValueError:
            return None
        return str(iface.ip)
    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    if is_authenticated():
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session.clear()
            session["authenticated"] = True
            session["username"] = username
            session.permanent = True
            flash(f"Sesion iniciada como {username}.", "ok")
            return redirect(safe_next_url())

        flash("Usuario o clave incorrectos.", "error")

    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    flash("Sesion cerrada.", "ok")
    return redirect(url_for("login"))


@app.get("/")
def index():
    used = get_used_ips()
    total_hosts = sum(1 for _ in WG_NETWORK.hosts())
    available = max(total_hosts - len(used), 0)
    next_free = first_free_ip()

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT w.wgid, w.host, w.ip, w.desc, w.date, w.EmpresaID, e.Nombre AS empresa
                FROM wgtable w
                LEFT JOIN Empresas e ON e.EmpresaID = w.EmpresaID
                ORDER BY INET_ATON(w.ip), w.host
                """
            )
            clients = cur.fetchall()

            cur.execute("SELECT EmpresaID, Nombre FROM Empresas ORDER BY Nombre")
            empresas = cur.fetchall()

    return render_template(
        "index.html",
        clients=clients,
        empresas=empresas,
        total_hosts=total_hosts,
        used_hosts=len(used),
        available_hosts=available,
        next_free=next_free,
        wg_network=str(WG_NETWORK),
        dns_domain=DNS_DOMAIN,
        now=datetime.now(),
    )


@app.get("/empresas")
def empresas_page():
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT e.EmpresaID, e.Nombre,
                       COUNT(w.wgid) AS total_clientes
                FROM Empresas e
                LEFT JOIN wgtable w ON w.EmpresaID = e.EmpresaID
                GROUP BY e.EmpresaID, e.Nombre
                ORDER BY e.Nombre
                """
            )
            empresas = cur.fetchall()
    return render_template("empresas.html", empresas=empresas)


@app.get("/auditoria-nombres")
def dns_audit_page():
    host_records, host_warnings = parse_name_records(HOSTS_FILE_PATH, "hosts")
    dns_records, dns_warnings = parse_name_records(DNSMASQ_FILE_PATH, "dnsmasq")
    hosts_content, hosts_content_warnings = read_text_file(HOSTS_FILE_PATH, "hosts")
    dnsmasq_content, dnsmasq_content_warnings = read_text_file(DNSMASQ_FILE_PATH, "dnsmasq")

    all_records = host_records + dns_records
    host_conflicts, ip_conflicts, host_internal, ip_internal = analyze_cross_conflicts(all_records)

    return render_template(
        "auditoria_nombres.html",
        hosts_path=HOSTS_FILE_PATH,
        dnsmasq_path=DNSMASQ_FILE_PATH,
        hosts_records=host_records,
        dnsmasq_records=dns_records,
        host_conflicts=host_conflicts,
        ip_conflicts=ip_conflicts,
        host_internal=host_internal,
        ip_internal=ip_internal,
        warnings=host_warnings + dns_warnings + hosts_content_warnings + dnsmasq_content_warnings,
        hosts_content=hosts_content,
        dnsmasq_content=dnsmasq_content,
        backup_dir=BACKUP_DIR,
    )


@app.post("/auditoria-nombres/guardar")
def save_dns_file():
    target = request.form.get("target", "").strip().lower()
    content = request.form.get("content", "")
    authorized = request.form.get("authorize", "")
    confirm_text = request.form.get("confirm_text", "").strip().upper()

    if authorized != "yes" or confirm_text != "AUTORIZO":
        flash("Cambio rechazado: debes autorizar y escribir AUTORIZO antes de guardar.", "error")
        return redirect(url_for("dns_audit_page"))

    if target == "hosts":
        source = "hosts"
        path = HOSTS_FILE_PATH
    elif target == "dnsmasq":
        source = "dnsmasq"
        path = DNSMASQ_FILE_PATH
    else:
        flash("Archivo objetivo invalido.", "error")
        return redirect(url_for("dns_audit_page"))

    try:
        backup_path = backup_and_write(path, content, source)
    except PermissionError:
        flash(f"Sin permisos para escribir en {path}. Ejecuta la app con permisos adecuados.", "error")
        return redirect(url_for("dns_audit_page"))
    except OSError as exc:
        flash(f"Error al guardar {path}: {exc}", "error")
        return redirect(url_for("dns_audit_page"))

    flash(
        f"{source} actualizado. Backup creado en {backup_path}. Fuente principal: dnsmasq.",
        "ok",
    )
    return redirect(url_for("dns_audit_page"))


@app.post("/empresas/add")
def add_empresa():
    nombre = request.form.get("nombre", "").strip()
    if not nombre:
        flash("El nombre de la empresa es obligatorio.", "error")
        return redirect(url_for("empresas_page"))

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM Empresas WHERE Nombre=%s", (nombre,))
            if cur.fetchone()["c"] > 0:
                flash(f"Ya existe una empresa llamada '{nombre}'.", "error")
                return redirect(url_for("empresas_page"))
            cur.execute("INSERT INTO Empresas (Nombre) VALUES (%s)", (nombre,))

    flash(f"Empresa '{nombre}' creada.", "ok")
    return redirect(url_for("empresas_page"))


@app.post("/empresas/<int:empresa_id>/update")
def update_empresa(empresa_id: int):
    nombre = request.form.get("nombre", "").strip()
    if not nombre:
        flash("El nombre no puede estar vacío.", "error")
        return redirect(url_for("empresas_page"))

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS c FROM Empresas WHERE Nombre=%s AND EmpresaID<>%s",
                (nombre, empresa_id),
            )
            if cur.fetchone()["c"] > 0:
                flash(f"Ya existe otra empresa llamada '{nombre}'.", "error")
                return redirect(url_for("empresas_page"))
            cur.execute("UPDATE Empresas SET Nombre=%s WHERE EmpresaID=%s", (nombre, empresa_id))

    flash(f"Empresa actualizada a '{nombre}'.", "ok")
    return redirect(url_for("empresas_page"))


@app.post("/empresas/<int:empresa_id>/delete")
def delete_empresa(empresa_id: int):
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM wgtable WHERE EmpresaID=%s", (empresa_id,))
            if cur.fetchone()["c"] > 0:
                flash("No se puede eliminar: tiene clientes asignados.", "error")
                return redirect(url_for("empresas_page"))
            cur.execute("SELECT Nombre FROM Empresas WHERE EmpresaID=%s", (empresa_id,))
            row = cur.fetchone()
            if not row:
                flash("Empresa no encontrada.", "error")
                return redirect(url_for("empresas_page"))
            cur.execute("DELETE FROM Empresas WHERE EmpresaID=%s", (empresa_id,))

    flash(f"Empresa '{row['Nombre']}' eliminada.", "ok")
    return redirect(url_for("empresas_page"))


@app.route("/clients/<int:wgid>/conf", methods=["GET", "POST"])
def client_conf(wgid: int):
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT host, ip, privatekey FROM wgtable WHERE wgid=%s", (wgid,))
            row = cur.fetchone()
    if not row:
        if request.method == "POST":
            return jsonify({"ok": False, "errors": ["Cliente no encontrado."]}), 404
        return ("Cliente no encontrado", 404)

    conf_path = conf_path_for_host(row["host"])

    if request.method == "POST":
        content = request.form.get("content", "")
        errors = validate_wg_client_conf(content)
        if errors:
            return jsonify({"ok": False, "errors": errors}), 400

        warnings: list[str] = []
        conf_ip = extract_interface_primary_ip(content)
        db_ip = (row.get("ip") or "").strip()
        if conf_ip and db_ip and conf_ip != db_ip:
            warnings.append(
                f"Advertencia: Address del .conf ({conf_ip}) no coincide con IP en BD ({db_ip})."
            )

        try:
            backup_path = backup_and_write(conf_path, content, f"client-conf-{row['host']}")
            os.chmod(conf_path, 0o600)
        except PermissionError:
            return (
                jsonify({"ok": False, "errors": [f"Sin permisos para guardar {conf_path}."]}),
                403,
            )
        except OSError as exc:
            return jsonify({"ok": False, "errors": [f"Error al guardar archivo: {exc}"]}), 500

        return jsonify(
            {
                "ok": True,
                "message": "Configuracion guardada correctamente.",
                "backup": backup_path,
                "warnings": warnings,
            }
        )

    # Si tiene privatekey en la BD la usamos; si no, intentamos leer el archivo .conf
    if os.path.isfile(conf_path):
        with open(conf_path, "r") as f:
            content = f.read()
    elif row["privatekey"]:
        content = (
            f"[Interface]\n"
            f"PrivateKey = {row['privatekey']}\n"
            f"Address = {row['ip']}/22\n"
            f"\n"
            f"[Peer]\n"
            f"PublicKey = {os.getenv('WG_SERVER_PUBKEY', '/NOf4w094d9IsydGIm5lVzrNVEGXa16wu/h8eVpuRVs=')}\n"
            f"AllowedIPs = {os.getenv('WG_NETWORK', '192.168.252.0/22')}\n"
            f"Endpoint = {os.getenv('WG_ENDPOINT', '45.170.252.107:51820')}\n"
            f"PersistentKeepalive = {os.getenv('WG_KEEPALIVE', '25')}\n"
        )
    else:
        content = f"# Sin configuracion guardada para {row['host']}\n# Usa el script wireguard-client.sh para regenerarla."

    return Response(content, mimetype="text/plain")


@app.post("/clients/add")
def add_client():
    host = request.form.get("host", "").strip()
    ip = request.form.get("ip", "").strip()
    empresa_id = request.form.get("empresa_id", "").strip()
    desc = request.form.get("desc", "").strip()

    if not host:
        flash("El host es obligatorio.", "error")
        return redirect(url_for("index"))

    if not empresa_id.isdigit():
        flash("Empresa invalida.", "error")
        return redirect(url_for("index"))

    if not ip:
        ip = first_free_ip() or ""

    if not valid_ip_in_pool(ip):
        flash(f"IP invalida o fuera de rango: {ip}", "error")
        return redirect(url_for("index"))

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM wgtable WHERE host=%s", (host,))
            if cur.fetchone()["c"] > 0:
                flash("Ya existe un cliente con ese host.", "error")
                return redirect(url_for("index"))

            cur.execute("SELECT COUNT(*) AS c FROM wgtable WHERE ip=%s", (ip,))
            if cur.fetchone()["c"] > 0:
                flash("Esa IP ya esta en uso.", "error")
                return redirect(url_for("index"))

            cur.execute(
                """
                INSERT INTO wgtable (host, ip, privatekey, publickey, `desc`, EmpresaID, `date`)
                VALUES (%s, %s, NULL, NULL, %s, %s, NOW())
                """,
                (host, ip, desc, int(empresa_id)),
            )

    flash(f"Cliente creado: {host} ({ip})", "ok")
    return redirect(url_for("index"))


@app.post("/clients/<int:wgid>/update")
def update_client(wgid: int):
    host = request.form.get("host", "").strip()
    ip = request.form.get("ip", "").strip()
    empresa_id = request.form.get("empresa_id", "").strip()
    desc = request.form.get("desc", "").strip()

    if not host or not valid_ip_in_pool(ip) or not empresa_id.isdigit():
        flash("Datos invalidos para actualizar.", "error")
        return redirect(url_for("index"))

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM wgtable WHERE host=%s AND wgid<>%s", (host, wgid))
            if cur.fetchone()["c"] > 0:
                flash("Ya existe otro cliente con ese host.", "error")
                return redirect(url_for("index"))

            cur.execute("SELECT COUNT(*) AS c FROM wgtable WHERE ip=%s AND wgid<>%s", (ip, wgid))
            if cur.fetchone()["c"] > 0:
                flash("Ya existe otro cliente con esa IP.", "error")
                return redirect(url_for("index"))

            cur.execute(
                """
                UPDATE wgtable
                SET host=%s, ip=%s, EmpresaID=%s, `desc`=%s
                WHERE wgid=%s
                """,
                (host, ip, int(empresa_id), desc, wgid),
            )

    flash(f"Cliente {wgid} actualizado.", "ok")
    return redirect(url_for("index"))


@app.post("/clients/<int:wgid>/delete")
def delete_client(wgid: int):
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT host, ip FROM wgtable WHERE wgid=%s", (wgid,))
            row = cur.fetchone()
            if not row:
                flash("Cliente no encontrado.", "error")
                return redirect(url_for("index"))
            cur.execute("DELETE FROM wgtable WHERE wgid=%s", (wgid,))

    flash(f"Cliente eliminado: {row['host']} ({row['ip']})", "ok")
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(
        host=os.getenv("APP_HOST", "0.0.0.0"),
        port=int(os.getenv("APP_PORT", "8080")),
        debug=False,
    )
