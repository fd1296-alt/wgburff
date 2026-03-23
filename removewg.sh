#!/bin/bash
# removewg.sh - Elimina un cliente WireGuard VPN

DIRW="$(dirname "$(realpath "$0")")"
source "$DIRW/config.env"

echo ""
$MYSQL -e "SELECT wgid, host, ip FROM ${MYSQL_DB}.wgtable ORDER BY host"
echo ""
read -p "ID a eliminar: " idEliminar

if ! [[ "$idEliminar" =~ ^[0-9]+$ ]]; then
    echo "ERROR: ID inválido." >&2; exit 1
fi

hostName=$($MYSQL -N -e "SELECT host FROM ${MYSQL_DB}.wgtable WHERE wgid = ${idEliminar}" 2>/dev/null)
if [[ -z "$hostName" ]]; then
    echo "ERROR: no existe cliente con ID ${idEliminar}." >&2; exit 1
fi

ipHost=$($MYSQL -N -e "SELECT ip FROM ${MYSQL_DB}.wgtable WHERE wgid = ${idEliminar}" 2>/dev/null)
dnsFqdn="${hostName}.${DNS_DOMAIN}"

echo ""
echo "  Se eliminará:"
echo "    ID    : ${idEliminar}"
echo "    Host  : ${hostName}"
echo "    IP    : ${ipHost}"
echo ""
read -p "¿Confirmar eliminación? [s/N]: " confirm
if [[ "${confirm,,}" != "s" ]]; then
    echo "Cancelado."; exit 0
fi

# ── eliminar de la base de datos ─────────────────────────────────────────────
$MYSQL -e "DELETE FROM ${MYSQL_DB}.wgtable WHERE wgid = ${idEliminar}"

# ── eliminar resolucion de nombres (dnsmasq recomendado) ────────────────────
if [[ "$NAME_RESOLUTION_MODE" == "dnsmasq" ]]; then
    if [[ -f "$DNS_RECORDS_FILE" ]]; then
        sed -i.bak "/ ${hostName} # wgburff$/d" "$DNS_RECORDS_FILE"
    fi
else
    if grep -q "${hostName}" "$HOSTS_FILE" 2>/dev/null; then
        sed -i.bak "/${hostName}/d" "$HOSTS_FILE"
    fi
fi

# ── eliminar peer del wg0.conf ────────────────────────────────────────────────
if grep -q "${ipHost}" "$WG_CONF" 2>/dev/null; then
    # Buscar la línea del [Peer] que precede a la IP (comentario o PublicKey)
    lineAllowed=$(grep -n "AllowedIPs.*${ipHost}" "$WG_CONF" | cut -d: -f1)
    if [[ -n "$lineAllowed" ]]; then
        # Retroceder hasta la línea vacía/[Peer] anterior
        lineStart=$(awk "NR<${lineAllowed} && /^\[Peer\]/{found=NR} END{print found+0}" "$WG_CONF")
        if [[ "$lineStart" -gt 0 ]]; then
            # Buscar línea en blanco antes del [Peer]
            linePrev=$(awk "NR<${lineStart} && /^$/{found=NR} END{print found+0}" "$WG_CONF")
            [[ "$linePrev" -gt 0 ]] && lineStart=$linePrev
            sed -i.bak "${lineStart},${lineAllowed}d" "$WG_CONF"
        fi
    fi
fi

# ── recargar servicios (solo en producción) ───────────────────────────────────
if [[ "$DEV_MODE" != "true" ]]; then
    wg syncconf wg0 <(wg-quick strip wg0)
    if [[ "$NAME_RESOLUTION_MODE" == "dnsmasq" ]]; then
        systemctl reload "$DNSMASQ_SERVICE"
    fi
fi

# ── eliminar archivo de configuración ────────────────────────────────────────
confFile="$DIRW/clientesWG/${hostName}.conf"
if [[ -f "$confFile" ]]; then
    rm "$confFile"
    echo "  Archivo ${confFile} eliminado."
fi

echo "✓ Cliente '${hostName}' eliminado correctamente."
if [[ "$NAME_RESOLUTION_MODE" == "dnsmasq" ]]; then
    echo "  DNS   : ${dnsFqdn} eliminado"
fi
