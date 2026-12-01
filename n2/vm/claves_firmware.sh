#!/usr/bin/env bash
# Claves de Secure Boot propias para la VM: hacemos de fabricante (PK) y de
# quien firma las actualizaciones de dbx (KEK), papel que en un PC real tienen
# el fabricante y Microsoft. El db y el dbx son los de Microsoft (sacados de
# OVMF_VARS_4M.ms.fd), para que el shim firmado por Microsoft siga arrancando;
# la KEK lleva la nuestra y la de Microsoft.
#
#   n2/vm/claves_firmware.sh SALIDA
#
# Deja en SALIDA los .auth que escribe la tarea tareas/claves_firmware.sh con
# el firmware en modo de configuración (db, dbx, KEK y, por último, PK). Las
# claves privadas quedan en n2/vm/claves/firmware/ (no se comparten con la VM).
set -euo pipefail
VM="$(cd "$(dirname "$0")" && pwd)"
F="$VM/claves/firmware"
SALIDA="$1"
MS=/usr/share/OVMF/OVMF_VARS_4M.ms.fd
mkdir -p "$F" "$SALIDA"

[[ -f "$F/guid" ]] || cat /proc/sys/kernel/random/uuid > "$F/guid"
G="$(cat "$F/guid")"
for c in pk kek; do
  if [[ ! -f "$F/$c.key" ]]; then
    openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
      -subj "/CN=Signet pruebas: ${c^^} de la VM/" \
      -keyout "$F/$c.key" -out "$F/$c.crt" 2>/dev/null
    chmod 600 "$F/$c.key"
  fi
  cert-to-efi-sig-list -g "$G" "$F/$c.crt" "$F/$c.esl"
done
for v in db dbx KEK; do
  python3 "$VM/variables_ovmf.py" "$MS" "$v" "$F/ms_$v.esl" >/dev/null
done
cat "$F/kek.esl" "$F/ms_KEK.esl" > "$F/KEK.esl"

firmar() {   # variable  clave  esl  salida
  sign-efi-sig-list -g "$G" -k "$F/$2.key" -c "$F/$2.crt" "$1" "$3" "$4" >/dev/null
}
firmar db kek "$F/ms_db.esl" "$SALIDA/db.auth"
firmar dbx kek "$F/ms_dbx.esl" "$SALIDA/dbx.auth"
firmar KEK pk "$F/KEK.esl" "$SALIDA/KEK.auth"
firmar PK pk "$F/pk.esl" "$SALIDA/PK.auth"
echo "Variables de Secure Boot propias en $SALIDA (PK y KEK de n2/vm/claves/firmware)"
