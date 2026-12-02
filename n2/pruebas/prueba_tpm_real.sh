#!/usr/bin/env bash
# El núcleo de signet.ko contra el TPM de verdad de este equipo (/dev/tpmrm0),
# no contra swtpm. Probado con el Pluton de un portátil AMD.
#
#   n2/pruebas/prueba_tpm_real.sh [DIRECTORIO_DE_TRABAJO]
#
# Qué toca del TPM, y deja como estaba al terminar (aunque algo falle):
#   - el PCR 23 (de aplicaciones, se puede reiniciar) hace de PCR de fase, en
#     lugar del 11 del sistema; un «arranque» es reiniciarlo y extenderlo;
#   - crea el contador NV 0x0181A110 y el índice del estado de propiedad
#     0x0181A111 (owner), y los borra al final;
#   - objetos y sesiones temporales, que se vacían.
# Necesita: acceso a /dev/tpmrm0 (grupo tss), owner sin contraseña, y la raíz
# del fabricante en n2/raices_tpm/ (para Pluton, la de Microsoft; los
# intermedios que no están en el TPM, en n2/raices_tpm/intermedios/).
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
N2="$(dirname "$AQUI")"
RAIZ="$(dirname "$N2")"
D="${1:-$AQUI/salida_tpm_real}"
T=/dev/tpmrm0
NV=0x0181A110
NV_ESTADO=0x0181A111
AUTORIDAD="$N2/vm/claves/autoridad.pem"
export TPM2TOOLS_TCTI="device:$T"
rm -rf "$D"; mkdir -p "$D/disp"
make -s -C "$AQUI" prueba_tpm_real
N="$AQUI/prueba_tpm_real"
S="python3 -m signet"
A="python3 $N2/firmar_estado.py"
cd "$RAIZ"

# Intermedios de disco, en DER seguidos.
for f in "$N2"/raices_tpm/intermedios/*.pem; do
  [[ -f "$f" ]] && openssl x509 -in "$f" -outform der
done > "$D/intermedios.der"
export SIGNET_INTERMEDIOS="$D/intermedios.der"

limpiar() {
  tpm2_nvundefine -C o $NV 2>/dev/null && echo "  (contador $NV borrado)" || true
  tpm2_nvundefine -C o $NV_ESTADO 2>/dev/null && echo "  (estado $NV_ESTADO borrado)" || true
  $N $T reiniciar-pcr 2>/dev/null && echo "  (PCR 23 a cero)" || true
}
trap limpiar EXIT
titulo() { echo; echo "━━━ $* ━━━"; }
debe_fallar() { if "$@"; then echo "  ‼ ERROR: esto debería haber fallado"; exit 1; else echo "  ✓ ha fallado, como debía"; fi; }
hsm() { sha256sum "$D/master/hsm/clave_contenido" | cut -c1-64; }
arranque() {   # simula un arranque: PCR 23 a cero, «UKI» medida y enter-initrd
  $N $T reiniciar-pcr
  $N $T extender "$1"
  $N $T extender enter-initrd
  echo "  (arranque con la «UKI» $1, en el PCR 23)"
}

titulo "0. El TPM de este equipo"
tpm2_getcap properties-fixed | awk '/TPM2_PT_MANUFACTURER:/{f=1} f&&/value:/{print "  fabricante: " $2; exit}'
for i in $NV $NV_ESTADO; do
  if tpm2_getcap handles-nv-index | grep -qi "$i"; then
    echo "  ‼ el índice $i ya existe: no sigo"; trap - EXIT; exit 1
  fi
done

titulo "1. La EK es auténtica: su cadena llega a la raíz del fabricante"
$N $T ek
echo "  Sin los intermedios de disco:"
SIGNET_INTERMEDIOS=/dev/null debe_fallar $N $T ek

titulo "2. La autoridad aprueba las «UKI» v1 y v2 y revoca la v1"
$A aprobar --clave "$AUTORIDAD" --version 1 --suceso uki-v1 --suceso enter-initrd -o "$D/v1.apr"
$A aprobar --clave "$AUTORIDAD" --version 2 --suceso uki-v2 --suceso enter-initrd -o "$D/v2.apr"
$A revocar --clave "$AUTORIDAD" --hasta 2 -o "$D/hasta2.rev"

titulo "3. Primer arranque (v1): aprovisionar en el TPM de verdad"
arranque uki-v1
time $N $T aprovisionar "$D/disp" "$D/v1.apr"
python3 - "$D/disp" <<'PY'
import sys
from signet import formato
d = sys.argv[1]
open(f"{d}/publica.pem", "wb").write(formato.publica_pem_de_tpm(open(f"{d}/d.pub", "rb").read()))
PY
echo "  ID del dispositivo: $($N - id "$D/disp")"

titulo "4. La tienda vende una canción a este equipo"
$S discografica "$D/disco" >/dev/null
$S cancion-demo "$D/original.wav" >/dev/null
$S masterizar "$D/original.wav" -o "$D/master" --nivel-minimo N2 >/dev/null
$S vender "$D/master" --discografica "$D/disco" --publica "$D/disp/publica.pem" -o "$D/c.signet"
python3 - "$D" <<'PY'
import sys
from signet import formato
d = sys.argv[1]
cab, tramas, _, _ = formato.leer(f"{d}/c.signet")
open(f"{d}/licencia.bin", "wb").write(formato.unb64(cab["licencia"]["clave_envuelta"]))
reglas = formato.reglas_binarias(cab, len(tramas))
open(f"{d}/reglas.bin", "wb").write(reglas)
falsa = bytearray(reglas); falsa[5] = 0
open(f"{d}/reglas_falsas.bin", "wb").write(falsa)
PY

titulo "5. Arranque (v1): S se desprecinta y la licencia se abre en el TPM"
arranque uki-v1
$N $T arrancar "$D/disp" -c "$D/v2.apr" -l "$D/licencia.bin" "$D/reglas.bin" | tee "$D/a.txt"
grep -q "$(hsm)" "$D/a.txt" && echo "  ✓ la clave de la canción es la del HSM"
cp "$D/disp/locales/v1.apr.apl" "$D/v1_guardada.apl"

titulo "6. ATAQUE: desprecintar S después de cerrar la fase"
debe_fallar $N $T desprecintar "$D/disp" "$D/disp/locales/v1.apr.apl"

titulo "7. Actualización a la v2 y revocación de la v1 (contador NV del TPM)"
arranque uki-v2
$N $T arrancar "$D/disp" -r "$D/hasta2.rev" -l "$D/licencia.bin" "$D/reglas.bin" | tee "$D/a.txt"
grep -q "$(hsm)" "$D/a.txt" && echo "  ✓ la compra sigue abriéndose con la v2"
echo "  contador: $($N $T contador)"

titulo "8. ATAQUE: volver a la v1, ya revocada"
arranque uki-v1
debe_fallar $N $T desprecintar "$D/disp" "$D/v1_guardada.apl"

titulo "9. ATAQUE: bajar el nivel mínimo en las reglas"
arranque uki-v2
debe_fallar $N $T arrancar "$D/disp" -l "$D/licencia.bin" "$D/reglas_falsas.bin"

titulo "10. ATAQUE: alguien en el bus cambia la EK, el contador o un PCR"
SIGNET_INTERPOSITOR=ek debe_fallar $N $T ek
SIGNET_INTERPOSITOR=lecturas debe_fallar $N $T contador
SIGNET_INTERPOSITOR=lecturas debe_fallar $N $T pcr 7

titulo "Fin: el núcleo funciona en el TPM de este equipo y los ataques fallan"
