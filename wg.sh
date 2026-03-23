#!/bin/bash
DIRW="$(dirname "$(realpath "$0")")" 
source "$DIRW/config.env"
wg genkey > "$DIRW/privatekey"
wg pubkey < "$DIRW/privatekey" > "$DIRW/pubkey"
