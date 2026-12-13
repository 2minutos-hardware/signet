#!/usr/bin/env bash
# Demostración completa del prototipo .signet (fase 1, nivel N3).
#
#   ./demo.sh             dos TPM simulados (swtpm)
#   ./demo.sh --tpm-real  dispositivo A = TPM real de esta máquina (/dev/tpmrm0),
#                         dispositivo B = TPM simulado
#
# No guarda nada persistente en el TPM real. Solo altera el PCR 23, que está
# reservado para aplicaciones y se restaura al final (y al reiniciar).
set -euo pipefail
cd "$(dirname "$0")"
D=demo_salida
rm -rf "$D"; mkdir -p "$D"
S="python3 -m signet"

TCTI_A="swtpm:host=127.0.0.1,port=2321"
TCTI_B="swtpm:host=127.0.0.1,port=2331"
if [[ "${1:-}" == "--tpm-real" ]]; then
  TCTI_A="device:/dev/tpmrm0"
  if [[ ! -r /dev/tpmrm0 || ! -w /dev/tpmrm0 ]]; then
    echo "Sin acceso a /dev/tpmrm0. Ejecutad:"
    echo "  sudo usermod -aG tss \$USER && newgrp tss"
    echo "y volved a lanzar ./demo.sh --tpm-real"
    exit 1
  fi
fi

arrancar_swtpm() {  # puerto
  mkdir -p "$D/swtpm_$1"
  swtpm socket --tpmstate dir="$D/swtpm_$1" --tpm2 \
    --server type=tcp,port="$1" --ctrl type=tcp,port=$(($1 + 1)) \
    --flags not-need-init,startup-clear --daemon --pid file="$D/swtpm_$1/pid"
}
parar() {   # por el canal de control (el perfil de AppArmor de swtpm puede no aceptar señales)
  for p in 2321 2331; do swtpm_ioctl --tcp 127.0.0.1:$((p + 1)) -s 2>/dev/null || true; done
  for p in "$D"/swtpm_*/pid; do [[ -f "$p" ]] && kill "$(cat "$p")" 2>/dev/null || true; done
}
trap parar EXIT
[[ "$TCTI_A" == swtpm* ]] && arrancar_swtpm 2321
arrancar_swtpm 2331
sleep 1

titulo() { echo; echo "━━━ $* ━━━"; }
debe_fallar() { if "$@"; then echo "  ‼ ERROR: esto debería haber fallado"; exit 1; fi; }

titulo "1. Preparación"
$S discografica "$D/discografica"
$S dispositivo "$D/dispositivo_A" --nombre "Coche de Ana" --tcti "$TCTI_A"
$S dispositivo "$D/dispositivo_B" --nombre "PC de Bruno" --tcti "$TCTI_B"
$S cancion-demo "$D/original.wav"

titulo "2. La discográfica cifra la canción UNA vez"
$S masterizar "$D/original.wav" -o "$D/master" --titulo "Primera canción sellada" --artista "Grupo Demo"

titulo "3. Ana compra la canción: se sella en el dialecto de SU dispositivo"
$S vender "$D/master" --discografica "$D/discografica" \
  --publica "$D/dispositivo_A/publica.pem" -o "$D/cancion_ana.signet"
$S inspeccionar "$D/cancion_ana.signet"

titulo "4. Ana la reproduce en su dispositivo"
$S reproducir "$D/cancion_ana.signet" --dispositivo "$D/dispositivo_A" \
  --confianza "$D/discografica/firma.pub" -o "$D/suena_en_A.wav"
$S detectar --discografica "$D/discografica" "$D/suena_en_A.wav" --dispositivos "$D/dispositivo_A" --original "$D/original.wav" | tail -1

titulo "5. ATAQUE: Bruno copia el archivo de Ana a su dispositivo"
debe_fallar $S reproducir "$D/cancion_ana.signet" --dispositivo "$D/dispositivo_B" \
  --confianza "$D/discografica/firma.pub" -o "$D/no.wav"

titulo "6. ATAQUE: Bruno copia también la clave del dispositivo de Ana"
mkdir -p "$D/dispositivo_B_robado"
cp "$D"/dispositivo_A/clave.* "$D/dispositivo_A/publica.pem" "$D/dispositivo_B_robado/"
python3 - "$D" "$TCTI_B" <<'PY'
import json, sys
d, tcti = sys.argv[1], sys.argv[2]
c = json.load(open(f"{d}/dispositivo_A/config.json"))
c.update(nombre="PC de Bruno (con la clave de Ana)", tcti=tcti)
json.dump(c, open(f"{d}/dispositivo_B_robado/config.json", "w"))
PY
debe_fallar $S reproducir "$D/cancion_ana.signet" --dispositivo "$D/dispositivo_B_robado" \
  --confianza "$D/discografica/firma.pub" -o "$D/no.wav"

titulo "7. ATAQUE: alguien modifica un solo byte del archivo"
python3 - "$D/cancion_ana.signet" "$D/modificada.signet" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read()); b[len(b) // 2] ^= 1
open(sys.argv[2], "wb").write(b)
PY
debe_fallar $S reproducir "$D/modificada.signet" --dispositivo "$D/dispositivo_A" \
  --confianza "$D/discografica/firma.pub" -o "$D/no.wav"

titulo "8. ATAQUE: el sistema de Ana ha sido modificado (cambia un PCR)"
$S pcr alterar --dispositivo "$D/dispositivo_A"
debe_fallar $S reproducir "$D/cancion_ana.signet" --dispositivo "$D/dispositivo_A" \
  --confianza "$D/discografica/firma.pub" -o "$D/no.wav"
$S pcr restaurar --dispositivo "$D/dispositivo_A"
echo "  Con el sistema restaurado vuelve a sonar:"
$S reproducir "$D/cancion_ana.signet" --dispositivo "$D/dispositivo_A" \
  --confianza "$D/discografica/firma.pub" -o "$D/suena_en_A.wav" | tail -1

titulo "9. Reglas: un estreno que exige nivel N2 no suena en un reproductor N3"
$S masterizar "$D/original.wav" -o "$D/master_estreno" --titulo "Estreno exclusivo" \
  --artista "Grupo Demo" --nivel-minimo N2
$S vender "$D/master_estreno" --discografica "$D/discografica" \
  --publica "$D/dispositivo_A/publica.pem" -o "$D/estreno_ana.signet"
debe_fallar $S reproducir "$D/estreno_ana.signet" --dispositivo "$D/dispositivo_A" \
  --confianza "$D/discografica/firma.pub" -o "$D/no.wav"

titulo "10. Fuga: alguien graba la salida analógica de Ana y la sube"
$S grabar "$D/suena_en_A.wav" "$D/grabacion_filtrada.wav"
$S detectar --discografica "$D/discografica" "$D/grabacion_filtrada.wav" --dispositivos "$D/dispositivo_A" "$D/dispositivo_B"
echo
echo "Control: la canción original, sin pasar por ningún reproductor:"
$S detectar --discografica "$D/discografica" "$D/original.wav" --dispositivos "$D/dispositivo_A" "$D/dispositivo_B"

titulo "Fin: todo lo esperado ha funcionado y todos los ataques han fallado"
