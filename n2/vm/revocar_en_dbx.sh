#!/usr/bin/env bash
# Prepara una actualización de dbx que añade el hash Authenticode de una UKI,
# firmada con la KEK de la VM (claves_firmware.sh): con ella el firmware y shim
# dejan de arrancar esa UKI. Es lo que haría Microsoft (o el fabricante) con
# una imagen vulnerable.
#
#   n2/vm/revocar_en_dbx.sh UKI.efi SALIDA.auth
#
# En la VM se aplica con: efi-updatevar -a -f SALIDA.auth dbx
set -euo pipefail
VM="$(cd "$(dirname "$0")" && pwd)"
F="$VM/claves/firmware"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
hash-to-efi-sig-list "$1" "$T/hash.esl" >/dev/null
sign-efi-sig-list -a -g "$(cat "$F/guid")" -k "$F/kek.key" -c "$F/kek.crt" \
  dbx "$T/hash.esl" "$2" >/dev/null
echo "Actualización de dbx con el hash de $(basename "$1") en $2"
