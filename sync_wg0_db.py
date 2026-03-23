#!/usr/bin/env python3
import argparse
import ipaddress
import os
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

import pymysql


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_ENV = os.path.join(BASE_DIR, "config.env")
GENERIC_COMPANY_NAME = "Generica"
GENERIC_DESC = "Importado desde wg0.conf"
HOST_LIMIT = 25


@dataclass
class PeerRecord:
    host_hint: str | None
    public_key: str | None
    ip: str | None


@dataclass
class DbRow:
    wgid: int
    host: str
    ip: str
    publickey: str | None
    privatekey: str | None
    desc: str | None
    empresa_id: int | None


def load_env(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    if not os.path.exists(path):
        return values
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            values[key.strip()] = val.strip().strip('"').strip("'")
    return values


def db_cfg() -> dict:
    env = load_env(CONFIG_ENV)
    return {
        "host": env.get("MYSQL_HOST", "127.0.0.1"),
        "port": int(env.get("MYSQL_PORT", "3306")),
        "user": env.get("MYSQL_USER", "wireguard"),
        "password": env.get("MYSQL_PASS", "W1r3Gu4rd"),
        "database": env.get("MYSQL_DB", "wireguarddb"),
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit": False,
    }


def reserved_ips_from_env() -> set[str]:
    env = load_env(CONFIG_ENV)
    network = ipaddress.ip_network(env.get("WG_NETWORK", "192.168.252.0/22"), strict=False)
    default_reserved = str(next(network.hosts(), ""))
    raw = env.get("WG_RESERVED_IPS", default_reserved)
    return {ip.strip() for ip in raw.split(",") if ip.strip()}


def sanitize_host(value: str) -> str:
    normalized = value.strip().lower()
    normalized = normalized.replace(" ", "-")
    normalized = re.sub(r"[^a-z0-9._-]", "-", normalized)
    normalized = re.sub(r"-+", "-", normalized).strip("-._")
    if not normalized:
        normalized = "generico"
    return normalized[:HOST_LIMIT]


def generic_host_for_ip(ip: str, used_hosts: set[str]) -> str:
    base = f"generico-{ip.replace('.', '-') }"
    base = sanitize_host(base)
    if base not in used_hosts:
        return base
    index = 2
    while True:
        suffix = f"-{index}"
        candidate = (base[: HOST_LIMIT - len(suffix)] + suffix).strip("-")
        if candidate not in used_hosts:
            return candidate
        index += 1


def parse_wg0_conf(path: str) -> list[PeerRecord]:
    peers: list[PeerRecord] = []
    current_section = ""
    current: dict[str, str | None] | None = None
    pending_comment: str | None = None

    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            stripped = raw.strip()
            if not stripped:
                continue

            if stripped.startswith("#"):
                comment = stripped[1:].strip()
                if comment:
                    pending_comment = comment
                continue

            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped[1:-1].strip()
                section_normalized = section.lower()
                if section_normalized == "peer":
                    if current and current.get("ip"):
                        peers.append(
                            PeerRecord(
                                host_hint=current.get("host_hint"),
                                public_key=current.get("public_key"),
                                ip=current.get("ip"),
                            )
                        )
                    current = {"host_hint": pending_comment, "public_key": None, "ip": None}
                    pending_comment = None
                else:
                    if current and current.get("ip"):
                        peers.append(
                            PeerRecord(
                                host_hint=current.get("host_hint"),
                                public_key=current.get("public_key"),
                                ip=current.get("ip"),
                            )
                        )
                    current = None
                current_section = section_normalized
                continue

            if current_section != "peer" or current is None or "=" not in stripped:
                continue

            key, value = [part.strip() for part in stripped.split("=", 1)]
            if key == "PublicKey":
                current["public_key"] = value
            elif key == "AllowedIPs":
                tokens = [token.strip() for token in value.split(",") if token.strip()]
                for token in tokens:
                    try:
                        network = ipaddress.ip_network(token, strict=False)
                    except ValueError:
                        continue
                    if network.version == 4 and network.prefixlen == 32:
                        current["ip"] = str(network.network_address)
                        break

    if current and current.get("ip"):
        peers.append(
            PeerRecord(
                host_hint=current.get("host_hint"),
                public_key=current.get("public_key"),
                ip=current.get("ip"),
            )
        )

    deduped: list[PeerRecord] = []
    seen: set[tuple[str | None, str | None]] = set()
    for peer in peers:
        marker = (peer.public_key, peer.ip)
        if marker in seen:
            continue
        seen.add(marker)
        deduped.append(peer)
    return deduped


def fetch_db_rows(conn) -> list[DbRow]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT wgid, host, ip, publickey, privatekey, `desc`, EmpresaID
            FROM wgtable
            ORDER BY wgid
            """
        )
        rows = cur.fetchall()
    return [
        DbRow(
            wgid=row["wgid"],
            host=row["host"],
            ip=row["ip"],
            publickey=row["publickey"],
            privatekey=row["privatekey"],
            desc=row["desc"],
            empresa_id=row["EmpresaID"],
        )
        for row in rows
    ]


def ensure_generic_company(conn, apply: bool) -> int:
    with conn.cursor() as cur:
        cur.execute("SELECT EmpresaID FROM Empresas WHERE Nombre=%s LIMIT 1", (GENERIC_COMPANY_NAME,))
        row = cur.fetchone()
        if row:
            return int(row["EmpresaID"])
        if not apply:
            return 1
        cur.execute("INSERT INTO Empresas (Nombre) VALUES (%s)", (GENERIC_COMPANY_NAME,))
        return int(cur.lastrowid)


def sync_peers(conf_path: str, apply: bool) -> int:
    peers = parse_wg0_conf(conf_path)
    if not peers:
        print("No se encontraron peers con AllowedIPs /32 en el archivo.")
        return 1
    reserved_ips = reserved_ips_from_env()

    conn = pymysql.connect(**db_cfg())
    try:
        company_id = ensure_generic_company(conn, apply)
        rows = fetch_db_rows(conn)
        by_ip = {row.ip: row for row in rows if row.ip}
        by_pub = {row.publickey: row for row in rows if row.publickey}
        used_hosts = {row.host for row in rows if row.host}
        summary = defaultdict(int)

        with conn.cursor() as cur:
            for peer in peers:
                if not peer.ip:
                    continue

                if peer.ip in reserved_ips:
                    print(f"SKIP ip reservada {peer.ip}")
                    summary["skipped_reserved"] += 1
                    continue

                db_row = None
                if peer.public_key and peer.public_key in by_pub:
                    db_row = by_pub[peer.public_key]
                elif peer.ip in by_ip:
                    # Si la IP ya existe pero con otra PublicKey y el archivo trae una
                    # PublicKey diferente, tratamos este peer como uno nuevo para reflejar
                    # fielmente el wg0.conf (caso de IP duplicada en origen).
                    existing = by_ip[peer.ip]
                    if peer.public_key and existing.publickey and peer.public_key != existing.publickey:
                        db_row = None
                    else:
                        db_row = existing

                host_hint = sanitize_host(peer.host_hint) if peer.host_hint else None

                if db_row:
                    updates = []
                    params: list = []

                    if peer.public_key and peer.public_key != (db_row.publickey or ""):
                        updates.append("publickey=%s")
                        params.append(peer.public_key)
                        summary["updated_publickey"] += 1

                    if peer.ip != db_row.ip:
                        updates.append("ip=%s")
                        params.append(peer.ip)
                        summary["updated_ip"] += 1
                        by_ip.pop(db_row.ip, None)
                        db_row.ip = peer.ip
                        by_ip[db_row.ip] = db_row

                    if host_hint and db_row.host.startswith("generico-") and db_row.host != host_hint and host_hint not in used_hosts:
                        updates.append("host=%s")
                        params.append(host_hint)
                        used_hosts.discard(db_row.host)
                        db_row.host = host_hint
                        used_hosts.add(host_hint)
                        summary["updated_host"] += 1

                    if updates:
                        params.append(db_row.wgid)
                        print(f"UPDATE wgid={db_row.wgid} host={db_row.host} ip={db_row.ip}")
                        if apply:
                            cur.execute(f"UPDATE wgtable SET {', '.join(updates)} WHERE wgid=%s", tuple(params))
                    else:
                        summary["unchanged"] += 1
                    continue

                new_host = host_hint if host_hint and host_hint not in used_hosts else generic_host_for_ip(peer.ip, used_hosts)
                used_hosts.add(new_host)
                print(f"INSERT host={new_host} ip={peer.ip} publickey={peer.public_key or 'NULL'}")
                summary["inserted"] += 1
                if apply:
                    cur.execute(
                        """
                        INSERT INTO wgtable (host, ip, privatekey, publickey, `desc`, EmpresaID, `date`)
                        VALUES (%s, %s, NULL, %s, %s, %s, %s)
                        """,
                        (new_host, peer.ip, peer.public_key, GENERIC_DESC, company_id, datetime.now()),
                    )
                    inserted_id = int(cur.lastrowid)
                    row = DbRow(
                        wgid=inserted_id,
                        host=new_host,
                        ip=peer.ip,
                        publickey=peer.public_key,
                        privatekey=None,
                        desc=GENERIC_DESC,
                        empresa_id=company_id,
                    )
                    by_ip[row.ip] = row
                    if row.publickey:
                        by_pub[row.publickey] = row

        print("Resumen:")
        for key in ("inserted", "updated_ip", "updated_publickey", "updated_host", "unchanged", "skipped_reserved"):
            print(f"  {key}: {summary[key]}")

        if apply:
            conn.commit()
            print("Cambios aplicados correctamente.")
        else:
            conn.rollback()
            print("Modo simulacion: no se aplicaron cambios.")
        return 0
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Sincroniza peers de wg0.conf hacia la base de datos wgtable.")
    parser.add_argument("conf_path", help="Ruta al archivo wg0.conf a importar")
    parser.add_argument("--apply", action="store_true", help="Aplica los cambios en la base de datos")
    args = parser.parse_args()

    if not os.path.exists(args.conf_path):
        print(f"Archivo no encontrado: {args.conf_path}")
        return 1

    return sync_peers(args.conf_path, args.apply)


if __name__ == "__main__":
    raise SystemExit(main())
