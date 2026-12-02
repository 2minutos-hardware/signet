#!/usr/bin/env bash
# Emparejamiento (SPEC 13.2 y 13.3) con dos TPM: L, el dispositivo que hace de
# llave personal y tiene la compra, y B, otro dispositivo del mismo dueño. L
# comprueba que B es un dispositivo Signet de verdad y le copia la licencia
# sin que la clave de la canción salga de su entorno seguro. Y los ataques.
#
#   n2/pruebas/prueba_emparejar.sh [DIRECTORIO_DE_TRABAJO]
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
N2="$(dirname "$AQUI")"
RAIZ="$(dirname "$N2")"
D="${1:-$AQUI/salida_emparejar}"
PL=2401
PB=2405
AUTORIDAD="$N2/vm/claves/autoridad.pem"
rm -rf "$D"; mkdir -p "$D"/{L,B,tpm_L,tpm_B}
make -s -C "$AQUI" prueba_nucleo
N="$AQUI/prueba_nucleo"
S="python3 -m signet"
A="python3 $N2/firmar_estado.py"
cd "$RAIZ"
"$N2/fabricar_tpm.sh" "$D/tpm_L" >/dev/null
"$N2/fabricar_tpm.sh" "$D/tpm_B" >/dev/null

parar() { swtpm_ioctl --tcp 127.0.0.1:$(($1 + 1)) -s 2>/dev/null || true; sleep 0.3; }
arranque() {   # puerto estado: reinicio del TPM, la UKI medida y enter-initrd
  parar "$1"
  swtpm socket --tpmstate dir="$2" --tpm2 --server type=tcp,port="$1" \
    --ctrl type=tcp,port=$(($1 + 1)) --flags not-need-init,startup-clear --daemon
  sleep 0.3
  $N "$1" extender uki-v1
  $N "$1" extender enter-initrd
}
trap 'parar $PL; parar $PB' EXIT
titulo() { echo; echo "━━━ $* ━━━"; }
debe_fallar() { if "$@"; then echo "  ‼ ERROR: esto debería haber fallado"; exit 1; else echo "  ✓ ha fallado, como debía"; fi; }
hsm() { sha256sum "$D/master/hsm/clave_contenido" | cut -c1-64; }

titulo "1. Dos dispositivos del mismo dueño: L (la llave) y B"
$A aprobar --clave "$AUTORIDAD" --version 1 --suceso uki-v1 --suceso enter-initrd -o "$D/v1.apr"
arranque $PL "$D/tpm_L"; $N $PL aprovisionar "$D/L" "$D/v1.apr"
arranque $PB "$D/tpm_B"; $N $PB aprovisionar "$D/B" "$D/v1.apr"

titulo "2. La tienda vende la canción a la llave (exige N2)"
$S discografica "$D/disco" >/dev/null
$S cancion-demo "$D/original.wav" >/dev/null
$S masterizar "$D/original.wav" -o "$D/master" --nivel-minimo N2 >/dev/null
python3 - "$D/L" <<'PY'
import sys
from signet import formato
d = sys.argv[1]
open(f"{d}/publica.pem", "wb").write(formato.publica_pem_de_tpm(open(f"{d}/d.pub", "rb").read()))
PY
$S vender "$D/master" --discografica "$D/disco" --publica "$D/L/publica.pem" -o "$D/c.signet"
python3 - "$D" <<'PY'
import sys
from signet import formato
d = sys.argv[1]
cab, tramas, _, _ = formato.leer(f"{d}/c.signet")
open(f"{d}/licencia.bin", "wb").write(formato.unb64(cab["licencia"]["clave_envuelta"]))
open(f"{d}/reglas.bin", "wb").write(formato.reglas_binarias(cab, len(tramas)))
PY
echo "  B todavía no puede abrirla:"
arranque $PB "$D/tpm_B"
debe_fallar $N $PB arrancar "$D/B" -l "$D/licencia.bin" "$D/reglas.bin"

titulo "3. Emparejar: L comprueba que B es un dispositivo Signet de verdad"
$N $PB identidad "$D/B"
$N - reto "$D/B" "$D/reto.bin"
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/B" -a "$D/reto.bin" 1 "$D/atestacion.bin" | grep -v "^  ("
arranque $PL "$D/tpm_L"
$N $PL arrancar "$D/L" -e "$D/reto.bin" "$D/B" 1 "$D/atestacion.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/licencia_B.bin" | grep -v "^  ("

titulo "4. B abre su copia de la licencia"
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/B" -l "$D/licencia_B.bin" "$D/reglas.bin" | tee "$D/a.txt" | grep -v "^  ("
grep -q "$(hsm)" "$D/a.txt" && echo "  ✓ es la clave de la canción (la del HSM)"
cmp -s "$D/licencia.bin" "$D/licencia_B.bin" || echo "  ✓ y es otra licencia, solo para B"

titulo "5. ATAQUE: repetir una atestación vieja con un reto nuevo"
$N - reto "$D/B" "$D/reto2.bin"
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -e "$D/reto2.bin" "$D/B" 1 "$D/atestacion.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/robada.bin"

titulo "6. ATAQUE: presentar otra clave D en lugar de la de B"
cp -r "$D/B" "$D/B_cambiada"
cp "$D/L/d.pub" "$D/B_cambiada/d.pub"
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -e "$D/reto.bin" "$D/B_cambiada" 1 "$D/atestacion.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/robada.bin"

titulo "7. ATAQUE: B dice ser N3 y el lanzamiento exige N2"
$N - reto "$D/B" "$D/reto3.bin"
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/B" -a "$D/reto3.bin" 0 "$D/atestacion3.bin" >/dev/null
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -e "$D/reto3.bin" "$D/B" 0 "$D/atestacion3.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/robada.bin"

titulo "8. B devuelve su copia: ya no la abre, ni restaurándola de una copia de seguridad"
cp "$D/licencia_B.bin" "$D/licencia_B_guardada.bin"   # root se guarda el archivo
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/B" -x "$D/licencia_B.bin" "$D/recibo.bin" | grep -v "^  ("
arranque $PB "$D/tpm_B"
debe_fallar $N $PB arrancar "$D/B" -l "$D/licencia_B_guardada.bin" "$D/reglas.bin"

titulo "9. La llave desempareja a B con su recibo; uno falsificado no vale"
python3 - "$D" <<'PY2'
import sys
d = sys.argv[1]
b = bytearray(open(f"{d}/recibo.bin", "rb").read()); b[21] ^= 1     # otra serie
open(f"{d}/recibo_falso.bin", "wb").write(b)
PY2
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -d "$D/B" "$D/recibo_falso.bin"
arranque $PL "$D/tpm_L"
$N $PL arrancar "$D/L" -d "$D/B" "$D/recibo.bin" | grep -v "^  ("

titulo "10. Sin recibo (dispositivo perdido) solo se puede unas pocas veces"
echo "  (si no, emparejar y desemparejar sin devolver daría copias sin límite)"
for i in 1 2 3 4 5; do
  $N - reto "$D/B" "$D/reto_$i.bin" >/dev/null
  arranque $PB "$D/tpm_B"
  $N $PB arrancar "$D/B" -a "$D/reto_$i.bin" 1 "$D/atest_$i.bin" >/dev/null
  arranque $PL "$D/tpm_L"
  $N $PL arrancar "$D/L" -e "$D/reto_$i.bin" "$D/B" 1 "$D/atest_$i.bin" \
    "$D/licencia.bin" "$D/reglas.bin" "$D/copia_$i.bin" >/dev/null
  arranque $PL "$D/tpm_L"
  if [ $i -lt 5 ]; then
    $N $PL arrancar "$D/L" -d "$D/B" - | grep -v "^  ("
  else
    echo "  La quinta vez:"
    debe_fallar $N $PL arrancar "$D/L" -d "$D/B" -
  fi
done

titulo "11. ATAQUE: claves propias en el TPM de B, creadas con la fase ya cerrada"
echo "  (root crea su D y su K en el TPM de verdad de B y las atestigua él mismo;"
echo "   si colara, descifraría la copia con su D: la clave de la canción en claro)"
arranque $PB "$D/tpm_B"
$N $PB extender leave-initrd
mkdir -p "$D/X"
$N $PB aprovisionar "$D/X" "$D/v1.apr" >/dev/null
cp "$D/B/identidad.der" "$D/X/"
$N - reto "$D/X" "$D/reto_x.bin"
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/X" -a "$D/reto_x.bin" 1 "$D/atestacion_x.bin" >/dev/null
echo "  (las claves están en un TPM de verdad y la atestación es correcta; pero se"
echo "   crearon fuera de un arranque aprobado)"
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -e "$D/reto_x.bin" "$D/X" 1 "$D/atestacion_x.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/robada.bin"

titulo "Fin: el emparejamiento copia la compra solo a dispositivos Signet de verdad"
