#!/bin/bash
# showclient.sh - Muestra la configuración de un cliente WireGuard

DIRW="$(dirname "$(realpath "$0")")"
source "$DIRW/config.env"

echo ""
$MYSQL -e "SELECT wgid, host, ip FROM ${MYSQL_DB}.wgtable ORDER BY host"
echo ""
read -p "ID a mostrar: " idMostrar

if ! [[ "$idMostrar" =~ ^[0-9]+$ ]]; then
    echo "ERROR: ID inválido." >&2; exit 1
fi

hostName=$($MYSQL -N -e "SELECT host FROM ${MYSQL_DB}.wgtable WHERE wgid = ${idMostrar}" 2>/dev/null)
if [[ -z "$hostName" ]]; then
    echo "ERROR: no existe cliente con ID ${idMostrar}." >&2; exit 1
fi

confFile="$DIRW/clientesWG/${hostName}.conf"
if [[ ! -f "$confFile" ]]; then
    echo "ERROR: no se encontró el archivo ${confFile}." >&2; exit 1
fi

echo ""
echo "══════════════════════════════════════"
echo "  Cliente: ${hostName}"
echo "══════════════════════════════════════"
cat "$confFile"
echo ""

# Mostrar QR si qrencode está disponible
if command -v qrencode &>/dev/null; then
    echo "── QR Code ────────────────────────────"
    qrencode -t ansiutf8 < "$confFile"
fi
