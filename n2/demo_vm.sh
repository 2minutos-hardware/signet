#!/usr/bin/env bash
# Demostración completa de la fase 2 (nivel N2) en la VM, desde cero:
# firmware y TPM nuevos, registro de la MOK, aprovisionamiento, venta,
# reproducción con signet.ko, actualización de la UKI sin perder las compras,
# y ataques.
#
#   n2/vm/construir.sh      (una vez; véase n2/vm/LEEME.md)
#   n2/demo_vm.sh
set -euo pipefail
N2="$(cd "$(dirname "$0")" && pwd)"
VM="$N2/vm"
RAIZ="$(dirname "$N2")"
C="$VM/compartido"
U="$VM/construccion"
S="python3 -m signet"
cd "$RAIZ"

titulo() { echo; echo "━━━━━━━━ $* ━━━━━━━━"; }
# Muestra la fase de arranque y la tarea de la VM (y los avisos de consola.py).
vm() {
  local tarea="$1"; shift
  cp "$VM/tareas/$tarea" "$C/tarea.sh"
  python3 "$VM/consola.py" "$@" 2>&1 | awk '
    /\[consola\]/ { print; fflush(); next }
    /arranque listo/ { p = 1; sub(/.*== signet-vm: /, "  [VM] "); print; fflush(); next }
    /fin de la tarea/ { p = 0; next }
    p && !/^[[:space:]]*$/ && !/esys/ && !/TPM error/ { print; fflush() }'
}

[[ -r "$VM/esp/vmlinuz" ]] || { echo "Antes: n2/vm/construir.sh"; exit 1; }

titulo "0. Firmware y TPM nuevos; UKI v1 y signet.ko firmados"
rm -rf "$VM/estado" "$C"
"$VM/construir.sh" | tail -1

titulo "1. La fundación registra su clave (MOK) para firmar signet.ko y las UKI"
vm registrar_mok.sh --clave-mok signet-n2 --instalacion

titulo "2. Primer arranque con el módulo: el initramfs aprovisiona el dispositivo"
touch "$C/aprovisionar"
vm aprovisionar.sh
$S n2-dispositivo "$C/dispositivo" --nombre "VM de Ana"

titulo "3. La tienda (fuera de la VM) vende un estreno que exige N2"
$S discografica "$C/discografica" >/dev/null
cp "$C/discografica/firma.pub" "$C/firma.pub"
$S cancion-demo "$C/original.wav" >/dev/null
$S masterizar "$C/original.wav" -o "$C/master" --titulo "Estreno exclusivo" \
  --artista "Grupo Demo" --nivel-minimo N2
$S vender "$C/master" --discografica "$C/discografica" \
  --publica "$C/dispositivo/publica.pem" -o "$C/cancion.signet"

titulo "4. Arranque normal (UKI v1): suena, y los ataques desde dentro fallan"
vm reproducir.sh

titulo "5. Lo que llegó a los altavoces de la VM lleva la marca del dispositivo"
$S detectar "$C/altavoces.wav" --dispositivos "$C/dispositivo"
$S grabar "$C/altavoces.wav" "$C/grabacion_analogica.wav" >/dev/null
echo "  Tras grabarlo en analógico (simulado):"
$S detectar "$C/grabacion_analogica.wav" --dispositivos "$C/dispositivo" | tail -2
echo "  Control, la canción original:"
$S detectar "$C/original.wav" --dispositivos "$C/dispositivo" | tail -1

titulo "6. ACTUALIZACIÓN: la distribución publica la UKI v2 y su aprobación"
VERSION=2 "$VM/construir.sh" | tail -1
echo "  El sistema, todavía con la UKI v1, convierte la aprobación de la v2 en local:"
vm arranque_alterado.sh --uki "$U/uki_v1.efi"
echo
echo "  Arranque con la UKI v2 (antes, con PCR 9 exacto, aquí se perdían las compras);"
echo "  la distribución revoca además la v1, y el sistema lo aplica al ver que la v2 va bien:"
python3 "$N2/firmar_estado.py" revocar --clave "$VM/claves/autoridad.pem" --hasta 2 -o "$C/revocacion.rev"
vm arranque_alterado.sh

titulo "6b. ATAQUE: volver a la UKI v1 (aprobada, firmada para Secure Boot, pero revocada)"
vm arranque_alterado.sh --uki "$U/uki_v1.efi"

titulo "7. ATAQUE: UKI con lockdown=integrity, firmada para Secure Boot pero sin aprobación de la autoridad"
vm arranque_alterado.sh --uki "$U/uki_integrity.efi"

titulo "8. ATAQUE: UKI sin firmar"
vm arranque_alterado.sh --uki "$U/uki_sin_firmar.efi" --tiempo 120

titulo "9. ATAQUE: desactivar Secure Boot"
vm arranque_alterado.sh --sin-secureboot

titulo "10. ATAQUE: el dueño registra su propia MOK y firma un signet.ko modificado"
if [[ ! -f "$VM/claves/atacante.key" ]]; then
  openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -keyout "$VM/claves/atacante.key" -out "$VM/claves/atacante.pem" -subj "/CN=Atacante/" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=digitalSignature" \
    -addext "extendedKeyUsage=codeSigning,1.3.6.1.4.1.2312.16.1.2" 2>/dev/null
fi
openssl x509 -in "$VM/claves/atacante.pem" -outform der -out "$C/atacante.der"
python3 - "$N2/modulo/signet.ko" "$C/signet_atacante.ko" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[b.find(b"Reproductor .signet")] ^= 0x20
open(sys.argv[2], "wb").write(b)
PY
"/lib/modules/$(uname -r)/build/scripts/sign-file" sha512 "$VM/claves/atacante.key" \
  "$VM/claves/atacante.pem" "$C/signet_atacante.ko"
# Sobre una copia del firmware, para no estropear la VM de la demo.
vm mok_atacante.sh --vars OVMF_VARS_atacante.fd --clave-mok atacante

titulo "11. Control: el sistema sin alterar (UKI v2) sigue reproduciendo"
vm arranque_alterado.sh

titulo "12. Initramfs con systemd (simulado): systemd mide las fases y el módulo no las repite"
echo salir > "$C/simular_systemd"
vm arranque_alterado.sh
rm -f "$C/simular_systemd"
echo "  (el PCR 11 es el del paso 11: enter-initrd y leave-initrd, una vez cada una)"

titulo "13. ATAQUE: un initramfs con systemd que no cierra la fase (sin leave-initrd)"
echo sin-salida > "$C/simular_systemd"
vm arranque_alterado.sh
rm -f "$C/simular_systemd"

titulo "Fin"
