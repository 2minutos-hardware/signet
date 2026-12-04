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
PR=2409
PN=2413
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
trap 'parar $PL; parar $PB; parar $PR; parar $PN' EXIT
titulo() { echo; echo "━━━ $* ━━━"; }
debe_fallar() { if "$@"; then echo "  ‼ ERROR: esto debería haber fallado"; exit 1; else echo "  ✓ ha fallado, como debía"; fi; }
hsm() { sha256sum "$D/master/hsm/clave_contenido" | cut -c1-64; }
# Atestación en los dos sentidos: quien va a recibir (B) le pone un reto a
# quien envía (L, por defecto la llave); L lo resuelve; B lo comprueba (que
# es Signet y que no está revocado) y solo entonces atestigua, para L.
#   atestar_para PUERTO_B DIR_B RETO_DE_L SALIDA NIVEL [PUERTO_L DIR_L] [-L LISTA]
# (-L: la lista para B; LISTA_ENVIA: la lista para L, si ya ha visto alguna)
atestar_para() {
  local pb=$1 db=$2 reto=$3 sal=$4 nivel=$5 pl=${6:-$PL} dl=${7:-$D/L} le=()
  shift 7 2>/dev/null || shift $#
  [ -n "${LISTA_ENVIA:-}" ] && le=(-L "$LISTA_ENVIA")
  $N - reto "$dl" "$D/reto_para_envia.bin" >/dev/null
  arranque "$pl" "$D/tpm_$(basename "$dl")"
  $N "$pl" arrancar "$dl" "${le[@]}" -a "$D/reto_para_envia.bin" 1 "$D/atest_envia.bin" >/dev/null
  arranque "$pb" "$D/tpm_$(basename "$db")"
  $N "$pb" arrancar "$db" "$@" -A "$reto" "$nivel" "$sal" "$D/reto_para_envia.bin" "$dl" \
    "$D/atest_envia.bin" 1
}

titulo "1. Dos dispositivos del mismo dueño: L (la llave) y B"
$A aprobar --clave "$AUTORIDAD" --version 1 --suceso uki-v1 --suceso enter-initrd -o "$D/v1.apr"
arranque $PL "$D/tpm_L"; $N $PL aprovisionar "$D/L" "$D/v1.apr"
$N $PL identidad "$D/L" >/dev/null
arranque $PB "$D/tpm_B"; $N $PB aprovisionar "$D/B" "$D/v1.apr"
echo "  Ana pone el PIN de su llave (hará falta para emparejar, prestar y vender):"
arranque $PL "$D/tpm_L"; $N $PL arrancar "$D/L" -P 2468 | grep -v "^  ("
export SIGNET_PIN=2468

titulo "2. La tienda vende la canción a la llave (exige N2)"
$S discografica "$D/disco" --clave-revocaciones "$N2/vm/claves/tienda.pem" >/dev/null
$S cancion-demo "$D/original.wav" >/dev/null
$S masterizar "$D/original.wav" -o "$D/master" --nivel-minimo N2 >/dev/null
python3 - "$D/L" <<'PY'
import sys
from signet import formato
d = sys.argv[1]
open(f"{d}/publica.pem", "wb").write(formato.publica_pem_de_tpm(open(f"{d}/d.pub", "rb").read()))
PY
$S dueno "$D/ana" | sed 's/^/  /'
$S dueno "$D/luis" >/dev/null
$S vender "$D/master" --discografica "$D/disco" --publica "$D/L/publica.pem" -o "$D/c.signet" \
  --dueno "$D/ana" --k "$D/L/k.pub"
echo "  Y una segunda canción, también de Ana:"
$S masterizar "$D/original.wav" -o "$D/master2" --titulo "Segunda" --nivel-minimo N2 >/dev/null
$S vender "$D/master2" --discografica "$D/disco" --publica "$D/L/publica.pem" -o "$D/c2.signet" \
  --dueno "$D/ana" --k "$D/L/k.pub"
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
echo "  B comprueba antes a la llave (atestación en los dos sentidos) y atestigua para ella:"
atestar_para $PB "$D/B" "$D/reto.bin" "$D/atestacion.bin" 1 | grep -v "^  (\|^S desp\|^fase"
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
atestar_para $PB "$D/B" "$D/reto3.bin" "$D/atestacion3.bin" 0 >/dev/null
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
  atestar_para $PB "$D/B" "$D/reto_$i.bin" "$D/atest_$i.bin" 1 >/dev/null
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

titulo "11. Otra persona (R, con su propia llave) entra en juego"
mkdir -p "$D/R" "$D/tpm_R"
"$N2/fabricar_tpm.sh" "$D/tpm_R" >/dev/null
arranque $PR "$D/tpm_R"; $N $PR aprovisionar "$D/R" "$D/v1.apr" >/dev/null
$N $PR identidad "$D/R" >/dev/null
atestar_r() {   # reto de la llave (L, o la dada) para R, y la atestación de R para ella
  $N - reto "$D/R" "$D/reto_r.bin" >/dev/null
  atestar_para $PR "$D/R" "$D/reto_r.bin" "$D/atest_r.bin" 1 "$@" >/dev/null
}
transferir() {   # tipo milisegundos salida
  arranque $PL "$D/tpm_L"
  $N $PL arrancar "$D/L" -t "$D/reto_r.bin" "$D/R" 1 "$D/atest_r.bin" \
    "$D/licencia.bin" "$D/reglas.bin" "$1" "$2" "$3" | grep -v "^  ("
}
abre() {   # puerto dir licencia: ¿abre la licencia y es la clave del HSM?
  arranque "$1" "$D/tpm_$(basename "$2")"
  if $N "$1" arrancar "$2" -l "$3" "$D/reglas.bin" > "$D/a.txt" 2>&1; then
    grep -q "$(hsm)" "$D/a.txt"
  else
    grep -a "desenvolver" "$D/a.txt" | sed 's/^/  /'; false
  fi
}

titulo "12. PRÉSTAMO: no mientras quede una copia fuera"
echo "  (B aún tiene la copia del paso 10: si Ana la prestara, sonaría en dos sitios)"
atestar_r
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -t "$D/reto_r.bin" "$D/R" 1 "$D/atest_r.bin" \
  "$D/licencia.bin" "$D/reglas.bin" prestamo 172800000 "$D/prestamo.bin"
echo "  B devuelve esa copia y Ana la recoge con su recibo:"
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/B" -x "$D/copia_5.bin" "$D/recibo_5.bin" >/dev/null
arranque $PL "$D/tpm_L"
$N $PL arrancar "$D/L" -g "$D/B" "$D/recibo_5.bin" | grep -v "^  ("

titulo "13. PRÉSTAMO: Ana le presta la canción a R durante dos días de uso"
atestar_r
transferir prestamo 172800000 "$D/prestamo.bin"
abre $PR "$D/R" "$D/prestamo.bin" && echo "  ✓ R la abre (es la clave del HSM)"
echo "  Mientras, Ana no puede usar su original:"
debe_fallar abre $PL "$D/L" "$D/licencia.bin"
abre $PR "$D/R" "$D/prestamo.bin" && echo "  ✓ tras un reinicio de R, sigue valiendo"

titulo "14. R devuelve el préstamo: Ana recupera su original y R ya no lo abre"
arranque $PR "$D/tpm_R"
$N $PR arrancar "$D/R" -x "$D/prestamo.bin" "$D/recibo_p.bin" | grep -v "^  ("
arranque $PL "$D/tpm_L"
$N $PL arrancar "$D/L" -g "$D/R" "$D/recibo_p.bin" | grep -v "^  ("
abre $PL "$D/L" "$D/licencia.bin" && echo "  ✓ Ana vuelve a abrir su original"
debe_fallar abre $PR "$D/R" "$D/prestamo.bin"

titulo "15. Un préstamo caduca: con el reloj del TPM de R, que no vuelve atrás"
atestar_r
transferir prestamo 2000 "$D/prestamo_corto.bin"
abre $PR "$D/R" "$D/prestamo_corto.bin" && echo "  ✓ R lo abre (préstamo de 2 s de uso)"
sleep 3
echo "  Tres segundos después:"
debe_fallar abre $PR "$D/R" "$D/prestamo_corto.bin"
arranque $PR "$D/tpm_R"
$N $PR arrancar "$D/R" -x "$D/prestamo_corto.bin" "$D/recibo_corto.bin" >/dev/null
arranque $PL "$D/tpm_L"
$N $PL arrancar "$D/L" -g "$D/R" "$D/recibo_corto.bin" >/dev/null && echo "  (devuelto aunque caducado: Ana lo recupera)"

titulo "16. VENTA: R pasa a tener su original; Ana ya no"
atestar_r
transferir venta 0 "$D/vendida.bin"
echo "  Luis lleva el registro de la venta (firmado por la llave de Ana) a la tienda:"
$S registrar-transferencia "$D/vendida.bin.reg" --discografica "$D/disco" \
  --licencia "$D/vendida.bin" --dueno "$D/luis" --k "$D/R/k.pub"
abre $PR "$D/R" "$D/vendida.bin" && echo "  ✓ R la abre: es suya"
echo "  Ana ya no la abre:"
debe_fallar abre $PL "$D/L" "$D/licencia.bin"
echo "  Ni la puede vender otra vez:"
atestar_r
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -t "$D/reto_r.bin" "$D/R" 1 "$D/atest_r.bin" \
  "$D/licencia.bin" "$D/reglas.bin" venta 0 "$D/otra.bin"

titulo "17. PIN: sin él, o equivocado, la llave no empareja; tres fallos la bloquean"
$N - reto "$D/B" "$D/reto_p.bin" >/dev/null
atestar_para $PB "$D/B" "$D/reto_p.bin" "$D/atest_p.bin" 1 >/dev/null
arranque $PL "$D/tpm_L"
echo "  Emparejar sin PIN:"
SIGNET_PIN= debe_fallar $N $PL arrancar "$D/L" -e "$D/reto_p.bin" "$D/B" 1 "$D/atest_p.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/copia_p.bin"
echo "  Dos PIN equivocados más, el bueno durante el bloqueo, y el bueno un minuto"
echo "  después (el TPM sigue encendido: la espera va con su reloj):"
arranque $PL "$D/tpm_L"
$N $PL arrancar "$D/L" -k 1111 -k 2222 -k 2468 -w 61 -k 2468 | grep "^PIN" | sed 's/^/  /' | tee "$D/p.txt"
grep -q "PIN 2222: demasiados\|PIN 2222: PIN equivocado" "$D/p.txt" && \
  grep -q "PIN 2468: demasiados" "$D/p.txt" && grep -q "PIN 2468: correcto" "$D/p.txt" && \
  echo "  ✓ tres fallos bloquean, y la espera termina" || { echo "  ‼ ERROR: el bloqueo del PIN no va como debe"; exit 1; }

titulo "18. Ana pierde su llave: con su frase, la tienda le devuelve lo que sigue siendo suyo"
mkdir -p "$D/N" "$D/tpm_N"
"$N2/fabricar_tpm.sh" "$D/tpm_N" >/dev/null
arranque $PN "$D/tpm_N"; $N $PN aprovisionar "$D/N" "$D/v1.apr" >/dev/null
$N $PN identidad "$D/N" >/dev/null
python3 - "$D/N" <<'PY2'
import sys
from signet import formato
d = sys.argv[1]
open(f"{d}/publica.pem", "wb").write(formato.publica_pem_de_tpm(open(f"{d}/d.pub", "rb").read()))
PY2
echo "  Con una frase mal copiada:"
debe_fallar $S recuperar --discografica "$D/disco" --frase "$(sed 's/^./Z/' "$D/ana/frase.txt")" \
  --publica "$D/N/publica.pem" --k "$D/N/k.pub" -o "$D/recuperadas"
echo "  Con la frase de Ana:"
$S recuperar --discografica "$D/disco" --frase-archivo "$D/ana/frase.txt" \
  --publica "$D/N/publica.pem" --k "$D/N/k.pub" -o "$D/recuperadas"
python3 - "$D" <<'PY2'
import glob, sys
from signet import formato
d = sys.argv[1]
r = glob.glob(f"{d}/recuperadas/*.signet")
assert len(r) == 1, r                    # solo la segunda: la primera la vendió
cab, tramas, _, _ = formato.leer(r[0])
open(f"{d}/rec.bin", "wb").write(formato.unb64(cab["licencia"]["clave_envuelta"]))
open(f"{d}/reglas2.bin", "wb").write(formato.reglas_binarias(cab, len(tramas)))
open(f"{d}/lista1.sgl", "wb").write(formato.unb64(cab["revocaciones"]))
print(f"  (recuperada: «{cab['metadatos']['titulo']}», con la lista de revocaciones "
      f"n.º {cab['reglas']['revocaciones']}, que ya lleva la llave perdida)")
PY2
echo "  ATAQUE: abrirla sin darle al módulo la lista que trae:"
arranque $PN "$D/tpm_N"
debe_fallar $N $PN arrancar "$D/N" -l "$D/rec.bin" "$D/reglas2.bin"
arranque $PN "$D/tpm_N"
$N $PN arrancar "$D/N" -L "$D/lista1.sgl" -l "$D/rec.bin" "$D/reglas2.bin" > "$D/a.txt"
grep -q "$(sha256sum "$D/master2/hsm/clave_contenido" | cut -c1-64)" "$D/a.txt" && \
  echo "  ✓ la llave nueva la abre (es la clave de la segunda canción)"
echo "  Las revocaciones que publica la tienda:"
$S revocaciones --discografica "$D/disco"

titulo "19. Robo: Luis revoca su llave robada; Ana no puede revocar la de Luis"
ID_R=$($N - id "$D/R")
debe_fallar $S revocar-llave --discografica "$D/disco" --frase-archivo "$D/ana/frase.txt" --dispositivo "$ID_R"
$S revocar-llave --discografica "$D/disco" --frase-archivo "$D/luis/frase.txt" --dispositivo "$ID_R"

titulo "20. Las llaves aplican las revocaciones de la tienda"
cp "$D/disco/lista.sgl" "$D/lista2.sgl"
python3 - "$D" <<'PY2'
import sys
d = sys.argv[1]
b = bytearray(open(f"{d}/lista2.sgl", "rb").read()); b[13] ^= 1     # otro ID
open(f"{d}/lista_falsa.sgl", "wb").write(b)
PY2
echo "  ATAQUE: una lista que no ha firmado la tienda:"
arranque $PN "$D/tpm_N"
debe_fallar $N $PN arrancar "$D/N" -L "$D/lista_falsa.sgl"
echo "  La llave nueva de Ana se niega a vender a la llave robada de Luis (R):"
LISTA_ENVIA="$D/lista2.sgl" atestar_r $PN "$D/N"
arranque $PN "$D/tpm_N"
debe_fallar $N $PN arrancar "$D/N" -L "$D/lista2.sgl" -t "$D/reto_r.bin" "$D/R" 1 "$D/atest_r.bin" \
  "$D/rec.bin" "$D/reglas2.bin" venta 0 "$D/a_robada.bin"
echo "  ATAQUE: volver a la lista anterior, en la que R aún no estaba:"
arranque $PN "$D/tpm_N"
debe_fallar $N $PN arrancar "$D/N" -L "$D/lista1.sgl" -t "$D/reto_r.bin" "$D/R" 1 "$D/atest_r.bin" \
  "$D/rec.bin" "$D/reglas2.bin" venta 0 "$D/a_robada.bin"
echo "  ATAQUE: o no darle ninguna (ya ha visto la n.º 2):"
arranque $PN "$D/tpm_N"
debe_fallar $N $PN arrancar "$D/N" -t "$D/reto_r.bin" "$D/R" 1 "$D/atest_r.bin" \
  "$D/rec.bin" "$D/reglas2.bin" venta 0 "$D/a_robada.bin"
echo "  Con la lista, a un dispositivo que no está revocado (B), la llave sí copia:"
$N - reto "$D/B" "$D/reto_b2.bin" >/dev/null
LISTA_ENVIA="$D/lista2.sgl" atestar_para $PB "$D/B" "$D/reto_b2.bin" "$D/atest_b2.bin" 1 $PN "$D/N" >/dev/null
arranque $PN "$D/tpm_N"
$N $PN arrancar "$D/N" -L "$D/lista2.sgl" -e "$D/reto_b2.bin" "$D/B" 1 "$D/atest_b2.bin" \
  "$D/rec.bin" "$D/reglas2.bin" "$D/copia_b2.bin" | grep -v "^  (\|^S desp\|^fase"
echo "  ATAQUE: la llave vieja de Ana (L, revocada al recuperar), que nunca ha visto la"
echo "  lista, intenta copiar a B; B tiene la lista y no atestigua para ella:"
$N - reto "$D/B" "$D/reto_lb.bin" >/dev/null
debe_fallar atestar_para $PB "$D/B" "$D/reto_lb.bin" "$D/atest_lb.bin" 1 $PL "$D/L" -L "$D/lista2.sgl"
echo "  ATAQUE: B atestigua, para N, el reto de la llave L; alguien se lo pasa a L:"
LISTA_ENVIA="$D/lista2.sgl" atestar_para $PB "$D/B" "$D/reto_lb.bin" "$D/atest_para_n.bin" 1 \
  $PN "$D/N" -L "$D/lista2.sgl" >/dev/null
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -e "$D/reto_lb.bin" "$D/B" 1 "$D/atest_para_n.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/robada.bin"
echo "  ATAQUE: o una atestación de B sin destinatario (la que se da al enviar):"
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/B" -L "$D/lista2.sgl" -a "$D/reto_lb.bin" 1 "$D/atest_sin.bin" >/dev/null
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -e "$D/reto_lb.bin" "$D/B" 1 "$D/atest_sin.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/robada.bin"
echo "  Y R, en cuanto ve la lista, deja de hacer operaciones de propiedad:"
$N - reto "$D/R" "$D/reto_r2.bin" >/dev/null
arranque $PR "$D/tpm_R"
debe_fallar $N $PR arrancar "$D/R" -L "$D/lista2.sgl" -a "$D/reto_r2.bin" 1 "$D/atest_r2.bin"

titulo "21. ATAQUE: claves propias en el TPM de B, creadas con la fase ya cerrada"
echo "  (root crea su D y su K en el TPM de verdad de B y las atestigua él mismo;"
echo "   si colara, descifraría la copia con su D: la clave de la canción en claro)"
arranque $PB "$D/tpm_B"
$N $PB extender leave-initrd
mkdir -p "$D/X"
$N $PB aprovisionar "$D/X" "$D/v1.apr" >/dev/null
cp "$D/B/identidad.der" "$D/X/"
$N - reto "$D/X" "$D/reto_x.bin"
arranque $PB "$D/tpm_B"
$N - reto "$D/L" "$D/reto_para_envia.bin" >/dev/null
arranque $PL "$D/tpm_L"
$N $PL arrancar "$D/L" -a "$D/reto_para_envia.bin" 1 "$D/atest_envia.bin" >/dev/null
arranque $PB "$D/tpm_B"
$N $PB arrancar "$D/X" -A "$D/reto_x.bin" 1 "$D/atestacion_x.bin" "$D/reto_para_envia.bin" "$D/L" \
  "$D/atest_envia.bin" 1 >/dev/null
echo "  (las claves están en un TPM de verdad y la atestación es correcta; pero se"
echo "   crearon fuera de un arranque aprobado)"
arranque $PL "$D/tpm_L"
debe_fallar $N $PL arrancar "$D/L" -e "$D/reto_x.bin" "$D/X" 1 "$D/atestacion_x.bin" \
  "$D/licencia.bin" "$D/reglas.bin" "$D/robada.bin"

titulo "Fin: el emparejamiento copia la compra solo a dispositivos Signet de verdad"
