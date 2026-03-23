#!/bin/bash
# wireguard-client.sh - Crea un nuevo cliente WireGuard VPN
# Autor original: carlos carrasquero fd1296@gmail.com

# Cargar configuración
DIRW="$(dirname "$(realpath "$0")")"
source "$DIRW/config.env"

# ── calcular primera IP libre desde el inicio del pool (reutiliza huecos) ───
used_ips="$($MYSQL -N -e "SELECT ip FROM ${MYSQL_DB}.wgtable" 2>/dev/null)"
nuevaIP=$(WG_NETWORK="$WG_NETWORK" WG_RESERVED_IPS="${WG_RESERVED_IPS:-}" USED_IPS="$used_ips" python3 - <<'PY'
import ipaddress
import os

network = ipaddress.ip_network(os.environ.get("WG_NETWORK", "192.168.252.0/22"), strict=False)
default_reserved = str(next(network.hosts(), ""))
reserved_raw = os.environ.get("WG_RESERVED_IPS", default_reserved)
reserved = {x.strip() for x in reserved_raw.split(",") if x.strip()}
used = {x.strip() for x in os.environ.get("USED_IPS", "").splitlines() if x.strip()}

for ip in network.hosts():
    candidate = str(ip)
    if candidate in reserved:
        continue
    if candidate not in used:
        print(candidate)
        raise SystemExit(0)

raise SystemExit(1)
PY
)
if [[ -z "$nuevaIP" ]]; then
    echo "ERROR: no hay IPs disponibles en ${WG_NETWORK}." >&2
    exit 1
fi

# ── pedir datos del nuevo cliente ────────────────────────────────────────────
echo ""
read -p "Nombre del nuevo host: " nombreCliente
if [[ -z "$nombreCliente" ]]; then
    echo "ERROR: el nombre no puede estar vacío." >&2; exit 1
fi

echo ""
$MYSQL -e "SELECT EmpresaID, Nombre FROM ${MYSQL_DB}.Empresas ORDER BY EmpresaID"
echo ""
read -p "Selecciona el ID de la empresa: " idEmpresa
if ! [[ "$idEmpresa" =~ ^[0-9]+$ ]]; then
    echo "ERROR: ID de empresa inválido." >&2; exit 1
fi

nombreEmpresa=$($MYSQL -N -e "SELECT Nombre FROM ${MYSQL_DB}.Empresas WHERE EmpresaID = ${idEmpresa}" 2>/dev/null)
if [[ -z "$nombreEmpresa" ]]; then
    echo "ERROR: no existe empresa con ID ${idEmpresa}." >&2; exit 1
fi

hostName="${nombreCliente}-${nombreEmpresa}"
dnsFqdn="${hostName}.${DNS_DOMAIN}"

# Verificar que el cliente no exista ya
existe=$($MYSQL -N -e "SELECT COUNT(*) FROM ${MYSQL_DB}.wgtable WHERE host = '${hostName}'" 2>/dev/null)
if [[ "$existe" -gt 0 ]]; then
    echo "ERROR: ya existe un cliente con el nombre '${hostName}'." >&2; exit 1
fi

# Verificar conflictos de IP y host en base de datos
existeIpDb=$($MYSQL -N -e "SELECT COUNT(*) FROM ${MYSQL_DB}.wgtable WHERE ip = '${nuevaIP}'" 2>/dev/null)
if [[ "$existeIpDb" -gt 0 ]]; then
    echo "ERROR: la IP ${nuevaIP} ya existe en la base de datos." >&2; exit 1
fi

# ── generar par de llaves WireGuard ─────────────────────────────────────────
"$DIRW/wg.sh" 1>/dev/null 2>/dev/null
privateKey=$(cat "$DIRW/privatekey")
publicKey=$(cat "$DIRW/pubkey")

echo ""
echo "  Host    : ${dnsFqdn}"
echo "  IP      : ${nuevaIP}"
echo "  PubKey  : ${publicKey}"
echo ""

# ── log de claves privadas (permisos 600) ────────────────────────────────────
echo "${nuevaIP} ${hostName} ${privateKey}" >> "$DIRW/privateKey.log"
chmod 600 "$DIRW/privateKey.log"

# ── resolucion de nombres (dnsmasq recomendado) ─────────────────────────────
if [[ "$NAME_RESOLUTION_MODE" == "dnsmasq" ]]; then
    touch "$DNS_RECORDS_FILE"
    if grep -q " ${hostName} # wgburff$" "$DNS_RECORDS_FILE"; then
        echo "ERROR: ya existe un registro DNS para '${hostName}'." >&2
        exit 1
    fi
    if grep -Eq "^${nuevaIP}[[:space:]]" "$DNS_RECORDS_FILE"; then
        echo "ERROR: la IP ${nuevaIP} ya existe en ${DNS_RECORDS_FILE}." >&2
        exit 1
    fi
    if grep -Eq "[[:space:]]${dnsFqdn}([[:space:]]|$)" "$DNS_RECORDS_FILE"; then
        echo "ERROR: el FQDN ${dnsFqdn} ya existe en ${DNS_RECORDS_FILE}." >&2
        exit 1
    fi
    echo "${nuevaIP} ${dnsFqdn} ${hostName} # wgburff" >> "$DNS_RECORDS_FILE"
else
    if grep -Eq "^${nuevaIP}[[:space:]]" "$HOSTS_FILE" 2>/dev/null; then
        echo "ERROR: la IP ${nuevaIP} ya existe en ${HOSTS_FILE}." >&2
        exit 1
    fi
    echo "${nuevaIP} ${dnsFqdn}" >> "$HOSTS_FILE"
fi

# ── agregar peer al wg0.conf ──────────────────────────────────────────────────
if grep -Eq "^# ${hostName}$" "$WG_CONF" 2>/dev/null; then
    echo "ERROR: ya existe un peer con host ${hostName} en ${WG_CONF}." >&2
    exit 1
fi
if grep -Eq "AllowedIPs[[:space:]]*=[[:space:]]*${nuevaIP}/32" "$WG_CONF" 2>/dev/null; then
    echo "ERROR: la IP ${nuevaIP}/32 ya existe en ${WG_CONF}." >&2
    exit 1
fi

{
    echo ""
    echo "[Peer]"
    echo "# ${hostName}"
    echo "PublicKey = ${publicKey}"
    echo "AllowedIPs = ${nuevaIP}/32"
} >> "$WG_CONF"

# ── recargar servicios (solo en producción) ───────────────────────────────────
if [[ "$DEV_MODE" != "true" ]]; then
    if [[ "$NAME_RESOLUTION_MODE" == "dnsmasq" ]]; then
        systemctl reload "$DNSMASQ_SERVICE"
    fi
    wg syncconf wg0 <(wg-quick strip wg0)
fi

# ── crear archivo .conf del cliente ──────────────────────────────────────────
clientConf="$DIRW/clientesWG/${hostName}.conf"
{
    echo "[Interface]"
    echo "PrivateKey = ${privateKey}"
    echo "Address = ${nuevaIP}/22"
    echo ""
    echo "[Peer]"
    echo "PublicKey = ${WG_SERVER_PUBKEY}"
    echo "AllowedIPs = ${WG_NETWORK}"
    echo "Endpoint = ${WG_ENDPOINT}"
    echo "PersistentKeepalive = ${WG_KEEPALIVE}"
} > "$clientConf"
chmod 600 "$clientConf"

# ── insertar en la base de datos ─────────────────────────────────────────────
$MYSQL "$MYSQL_DB" -e "INSERT INTO wgtable (host, ip, privatekey, publickey, EmpresaID, date) VALUES ('${hostName}', '${nuevaIP}', '${privateKey}', '${publicKey}', ${idEmpresa}, CURDATE());"

echo "✓ Cliente '${hostName}' creado correctamente."
echo "  Config: ${clientConf}"
if [[ "$NAME_RESOLUTION_MODE" == "dnsmasq" ]]; then
    echo "  DNS   : ${dnsFqdn} -> ${nuevaIP}"
fi
