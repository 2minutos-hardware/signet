#!/usr/bin/env bash
# Prepara una actualización de db que añade un certificado nuevo (una «CA de
# 2023» de prueba), firmada con la KEK de la VM (claves_firmware.sh). Es lo que
# hacen Microsoft y los fabricantes al renovar sus certificados de Secure Boot.
#
#   n2/vm/anadir_a_db.sh SALIDA.auth
#
# En la VM se aplica con: efi-updatevar -a -f SALIDA.auth db
set -euo pipefail
VM="$(cd "$(dirname "$0")" && pwd)"
F="$VM/claves/firmware"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" -days 3650 \
  -subj "/CN=Signet CA de prueba 2023/" 2>/dev/null
cert-to-efi-sig-list -g "$(cat "$F/guid")" "$T/ca.pem" "$T/ca.esl" >/dev/null
sign-efi-sig-list -a -g "$(cat "$F/guid")" -k "$F/kek.key" -c "$F/kek.crt" \
  db "$T/ca.esl" "$1" >/dev/null
echo "Actualización de db con una CA nueva en $1"
