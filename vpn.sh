#!/bin/bash
# vpn.sh - Menú principal de gestión WireGuard

DIRW="$(dirname "$(realpath "$0")")"
source "$DIRW/config.env"

while true; do
    clear
    echo "╔══════════════════════════════════════╗"
    echo "║     Gestión VPN WireGuard - BURFF    ║"
    if [[ "$DEV_MODE" == "true" ]]; then
    echo "║          [ MODO DESARROLLO ]         ║"
    fi
    echo "╠══════════════════════════════════════╣"
    echo "║  1. Crear cliente                    ║"
    echo "║  2. Eliminar cliente                 ║"
    echo "║  3. Mostrar config / QR de cliente   ║"
    echo "║  4. Listar todos los clientes        ║"
    echo "║  5. Salir                            ║"
    echo "╚══════════════════════════════════════╝"
    read -n1 -p " Opción: " opcion
    echo ""

    case $opcion in
        1)
            echo ""
            "$DIRW/wireguard-client.sh"
            read -p "Presione Enter para continuar..."
            ;;
        2)
            echo ""
            "$DIRW/removewg.sh"
            read -p "Presione Enter para continuar..."
            ;;
        3)
            echo ""
            "$DIRW/showclient.sh"
            read -p "Presione Enter para continuar..."
            ;;
        4)
            echo ""
            $MYSQL -e "SELECT wgid, host, ip, date FROM ${MYSQL_DB}.wgtable ORDER BY host"
            echo ""
            read -p "Presione Enter para continuar..."
            ;;
        5)
            exit 0
            ;;
        *)
            echo "Opción inválida."
            sleep 1
            ;;
    esac
done
