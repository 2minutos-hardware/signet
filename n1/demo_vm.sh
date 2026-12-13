#!/usr/bin/env bash
# Demostración de N1 en QEMU con TrustZone (TF-A + OP-TEE + Linux), desde
# cero: aprovisionar, vender un estreno que exige N1, reproducir por la TA con
# salida por el «DAC» seguro, comprobar la marca y atacar desde el mundo normal.
#
#   n1/vm/construir.sh      (véase n1/LEEME.md)
#   n1/demo_vm.sh
set -euo pipefail
N1="$(cd "$(dirname "$0")" && pwd)"
VM="$N1/vm"
RAIZ="$(dirname "$N1")"
C="$VM/compartido"
S="python3 -m signet"
cd "$RAIZ"

titulo() { echo; echo "━━━━━━━━ $* ━━━━━━━━"; }
vm() {
  cp "$VM/tareas/$1" "$C/tarea.sh"
  python3 "$VM/arrancar.py" 2>&1 | awk '
    /\[arrancar\]/ { print; fflush(); next }
    /signet-n1: arranque listo/ { p = 1; sub(/.*== signet-n1: /, "  [VM ARM] "); print; fflush(); next }
    /signet-n1: fin de la tarea/ { p = 0; next }
    p && !/^[[:space:]]*$/ { print; fflush() }'
}
segura() {   # lo que OP-TEE dejó en su consola (UART segura), sin el audio
  grep -a "signet:" "$C/uart_segura.log" | grep -av "SIGNET-PCM" | sed 's/^/  [mundo seguro] /' | tail -"${1:-8}"
}

[[ -f "$N1/construccion/linux/arch/arm64/boot/Image" ]] || { echo "Antes: n1/vm/construir.sh"; exit 1; }
rm -rf "$C"/{tee,dispositivo,cancion,discografica,master} "$C"/*.wav "$C"/*.signet "$C"/*.log
"$VM/construir.sh" >/dev/null

titulo "1. La TA crea la clave del dispositivo dentro del TEE"
vm aprovisionar.sh
segura 3
$S n1-dispositivo "$C/dispositivo" --nombre "Coche de Ana (N1)"

titulo "2. La tienda vende un estreno que solo puede sonar en N1"
$S discografica "$C/discografica" >/dev/null
$S cancion-demo "$C/original.wav" >/dev/null
$S masterizar "$C/original.wav" -o "$C/master" --titulo "Estreno solo N1" \
  --artista "Grupo Demo" --nivel-minimo N1
$S vender "$C/master" --discografica "$C/discografica" \
  --publica "$C/dispositivo/publica.pem" -o "$C/cancion.signet"
$S n1-preparar "$C/cancion.signet" "$C/cancion" --confianza "$C/discografica/firma.pub"

titulo "3. Arranque: suena por el DAC seguro, y los ataques desde Linux fallan"
vm reproducir.sh
echo
echo "  Lo que registró el mundo seguro:"
segura 12

titulo "4. Lo que salió por el DAC lleva la marca del dispositivo"
python3 "$VM/dac.py" "$C/uart_segura.log" "$C/altavoces.wav"
$S detectar --discografica "$C/discografica" "$C/altavoces.wav" --dispositivos "$C/dispositivo" --original "$C/original.wav"
echo "  Control, la canción original:"
$S detectar --discografica "$C/discografica" "$C/original.wav" --dispositivos "$C/dispositivo" | tail -1

titulo "Fin"
