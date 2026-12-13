#!/usr/bin/env bash
# Prueba del núcleo de signet.ko (el mismo C que va en el kernel) contra swtpm,
# sin kernel ni VM: protocolo TPM, sesiones cifradas, aprobaciones de la
# autoridad convertidas en locales, revocación con contador NV, cierre de
# fase, etiqueta de reglas y marca de agua.
#
#   n2/pruebas/prueba_nucleo.sh [DIRECTORIO_DE_TRABAJO]
#
# Un «arranque» se simula así: reinicio del TPM, systemd-stub mide la UKI en el
# PCR 11 (aquí, el suceso "uki-v1") y el initramfs marca "enter-initrd".
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
N2="$(dirname "$AQUI")"
RAIZ="$(dirname "$N2")"
D="${1:-$AQUI/salida}"
P=2361
AUTORIDAD="$N2/vm/claves/autoridad.pem"
rm -rf "$D"; mkdir -p "$D/tpm" "$D/disp"
"$N2/fabricar_tpm.sh" "$D/tpm"   # TPM con EK certificada por el fabricante de pruebas
make -s -C "$AQUI"
N="$AQUI/prueba_nucleo"
S="python3 -m signet"
A="python3 $N2/firmar_estado.py"
cd "$RAIZ"

arrancar_tpm() {
  swtpm socket --tpmstate dir="$D/tpm" --tpm2 --server type=tcp,port=$P \
    --ctrl type=tcp,port=$((P + 1)) --flags not-need-init,startup-clear --daemon
  sleep 0.3
}
parar_tpm() { swtpm_ioctl --tcp 127.0.0.1:$((P + 1)) -s 2>/dev/null || true; sleep 0.3; }
arranque() {   # arranque UKI: reinicio y medidas de systemd-stub y del initramfs
  parar_tpm; arrancar_tpm
  $N $P extender "$1"
  $N $P extender enter-initrd
  echo "  (arranque con la UKI «$1»)"
}
trap parar_tpm EXIT
titulo() { echo; echo "━━━ $* ━━━"; }
debe_fallar() { if "$@"; then echo "  ‼ ERROR: esto debería haber fallado"; exit 1; else echo "  ✓ ha fallado, como debía"; fi; }
hsm() { sha256sum "$D/master/hsm/clave_contenido" | cut -c1-64; }
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$P"

openssl genrsa -out "$D/atacante.pem" 2048 2>/dev/null
arrancar_tpm

titulo "1. La autoridad aprueba las UKI v1 y v2 y, más tarde, revoca la v1"
$A aprobar --clave "$AUTORIDAD" --version 1 --suceso uki-v1 --suceso enter-initrd -o "$D/v1.apr"
$A aprobar --clave "$AUTORIDAD" --version 2 --suceso uki-v2 --suceso enter-initrd -o "$D/v2.apr"
$A revocar --clave "$AUTORIDAD" --hasta 2 -o "$D/hasta2.rev"
echo "  (son genéricas: valen igual para cualquier dispositivo)"

titulo "2. Primer arranque (UKI v1): el módulo aprovisiona y convierte la aprobación v1"
arranque uki-v1
$N $P aprovisionar "$D/disp" "$D/v1.apr"
python3 - "$D/disp" <<'PY'
import sys
from signet import formato
d = sys.argv[1]
pem = formato.publica_pem_de_tpm(open(f"{d}/d.pub", "rb").read())
open(f"{d}/publica.pem", "wb").write(pem)
print("  ID calculado en Python:", formato.id_dispositivo(pem))
PY
echo "  ID calculado en C:      $($N - id "$D/disp")"

titulo "3. La tienda vende una canción a ese dispositivo"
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
falsa = bytearray(reglas); falsa[5] = 0          # nivel mínimo N2 -> N3
open(f"{d}/reglas_falsas.bin", "wb").write(falsa)
PY
echo "  clave en el HSM, SHA-256: $(hsm)"

titulo "4. Arranque con la UKI v1: suena. Llega la v2 y el módulo convierte su aprobación"
arranque uki-v1
$N $P arrancar "$D/disp" -c "$D/v2.apr" -l "$D/licencia.bin" "$D/reglas.bin" | tee "$D/a.txt"
grep -q "$(hsm)" "$D/a.txt" && echo "  ✓ la clave desenvuelta es la del HSM"
cp "$D/disp/locales/v1.apr.apl" "$D/v1_local_guardada.apl"   # el atacante se la guarda

titulo "5. ACTUALIZACIÓN: arranque con la UKI v2 y revocación de la v1"
arranque uki-v2
$N $P arrancar "$D/disp" -r "$D/hasta2.rev" -l "$D/licencia.bin" "$D/reglas.bin" | tee "$D/a.txt"
grep -q "$(hsm)" "$D/a.txt" && echo "  ✓ la canción comprada sigue abriéndose con la UKI v2"

titulo "6. ATAQUE: volver a la UKI v1 (aprobada antes, ahora revocada)"
arranque uki-v1
debe_fallar $N $P desprecintar "$D/disp" "$D/v1_local_guardada.apl"

titulo "7. Control: la UKI v2 sigue valiendo"
arranque uki-v2
$N $P arrancar "$D/disp" -l "$D/licencia.bin" "$D/reglas.bin" | grep -q "$(hsm)" && echo "  ✓ suena"

titulo "8. ATAQUE: desprecintar S después del cierre (leave-initrd)"
debe_fallar $N $P desprecintar "$D/disp" "$D/disp/locales/v2.apr.apl"

titulo "9. ATAQUE: una aprobación local falsificada (firmada sin K)"
python3 - "$D" <<'PY'
import os, sys
d = sys.argv[1]
b = bytearray(open(f"{d}/disp/locales/v2.apr.apl", "rb").read())
b[44:] = os.urandom(256)
open(f"{d}/falsa.apl", "wb").write(b)
PY
arranque uki-v2
debe_fallar $N $P desprecintar "$D/disp" "$D/falsa.apl"

titulo "10. ATAQUE: el atacante firma su propia aprobación genérica para una UKI modificada"
$A aprobar --clave "$D/atacante.pem" --version 9 --suceso uki-modificada --suceso enter-initrd -o "$D/atacante.apr" >/dev/null
arranque uki-v2
$N $P arrancar "$D/disp" -c "$D/atacante.apr" 2>&1 | grep -a "convertir\|desprecintado" | sed 's/^/  /'
[ ! -f "$D/disp/locales/atacante.apr.apl" ] && echo "  ✓ el módulo no la convierte: la firma no es de la autoridad"

titulo "11. ATAQUE: el atacante firma su propia revocación (para bloquear la v2)"
$A revocar --clave "$D/atacante.pem" --hasta 99 -o "$D/atacante.rev" >/dev/null
arranque uki-v2
$N $P arrancar "$D/disp" -r "$D/atacante.rev" | grep -a "revoca" | sed 's/^/  /'

titulo "12. Por qué la autoridad solo aprueba el estado enter-initrd"
echo "  Si aprobara el estado posterior al cierre, S volvería a abrirse:"
$A aprobar --clave "$AUTORIDAD" --version 2 --suceso uki-v2 --suceso enter-initrd --suceso leave-initrd -o "$D/tras_cierre.apr" >/dev/null
arranque uki-v2
$N $P arrancar "$D/disp" -c "$D/tras_cierre.apr" >/dev/null
if $N $P desprecintar "$D/disp" "$D/disp/locales/tras_cierre.apr.apl" >/dev/null; then
  echo "  ✓ confirmado: con esa aprobación S se abre después del cierre, así que nunca se firma"
else
  echo "  ‼ inesperado: no se ha abierto"; exit 1
fi
rm -f "$D/disp/locales/tras_cierre.apr.apl"

titulo "13. ATAQUE: usar la clave del dispositivo con tpm2-tools, sin S"
vaciar() { tpm2_flushcontext -t; tpm2_flushcontext -s; }
tpm2_createprimary -Q -C o -G ecc256:null:aes128cfb \
  -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt" -c "$D/p.ctx"; vaciar
tpm2_load -Q -C "$D/p.ctx" -u "$D/disp/d.pub" -r "$D/disp/d.priv" -c "$D/d.ctx"; vaciar
debe_fallar tpm2_rsadecrypt -Q -c "$D/d.ctx" -s oaep -l "$(sha256sum "$D/reglas.bin" | cut -c1-32)" \
  -o "$D/robada" "$D/licencia.bin" 2>/dev/null
vaciar

titulo "14. ATAQUE: cambiar las reglas (bajar el nivel mínimo de N2 a N3)"
arranque uki-v2
debe_fallar $N $P arrancar "$D/disp" -l "$D/licencia.bin" "$D/reglas_falsas.bin"

titulo "15. Marca de agua: la del C la detecta el detector de Python"
python3 - "$D" <<'PY'
import sys
from signet import audio
d = sys.argv[1]
pista, fr = audio.leer_wav(f"{d}/original.wav")
open(f"{d}/original.pcm", "wb").write(audio.a_pcm(pista))
PY
W="$(python3 -c 'import os; print(os.urandom(32).hex())')"   # la clave de marca (de la tienda)
$N - marca "$W" 2 < "$D/original.pcm" > "$D/marcado.pcm"
python3 - "$D" "$W" <<'PY'
import os, sys
from signet import audio, marca
d, w = sys.argv[1], bytes.fromhex(sys.argv[2])
pista = audio.de_pcm(open(f"{d}/marcado.pcm", "rb").read(), 2)
grab = marca.simular_grabacion(pista, 44100)
z, _ = marca.puntuacion(grab, w)
z_otro, _ = marca.puntuacion(grab, os.urandom(32))
print(f"  grabación analógica simulada: z = {z:.1f} con la clave correcta, {z_otro:.1f} con otra")
assert z > marca.UMBRAL > z_otro
PY
echo "  ✓ marca encontrada"

titulo "16. ATAQUE: root borra el contador y lo crea de nuevo para volver a empezar de 0"
arranque uki-v2
ANTES=$($N $P contador)
tpm2_nvundefine -C o 0x0181A110
tpm2_nvdefine -C o 0x0181A110 -s 8 -a "nt=counter|authwrite|ownerread|no_da" -p atacante >/dev/null
tpm2_nvincrement -C 0x0181A110 -P atacante 0x0181A110
DESPUES=$($N $P contador)
echo "  contador antes: $ANTES; después de borrarlo y crearlo otra vez: $DESPUES"
[ "$DESPUES" -ge "$ANTES" ] && echo "  ✓ el TPM no deja que baje: no hay vuelta atrás posible"
debe_fallar $N $P desprecintar "$D/disp" "$D/v1_local_guardada.apl"
echo "  (lo que sí consigue es bloquear el dispositivo, como borrar sus archivos:"
echo "   hay que volver a aprovisionar, y para no perder compras hace falta la recuperación)"

P2=$((P + 4))
otro_tpm() {   # arranca un segundo swtpm con el estado del directorio dado
  swtpm_ioctl --tcp 127.0.0.1:$((P2 + 1)) -s 2>/dev/null || true; sleep 0.3
  swtpm socket --tpmstate dir="$1" --tpm2 --server type=tcp,port=$P2 \
    --ctrl type=tcp,port=$((P2 + 1)) --flags not-need-init,startup-clear --daemon
  sleep 0.3
}
parar_otro() { swtpm_ioctl --tcp 127.0.0.1:$((P2 + 1)) -s 2>/dev/null || true; sleep 0.3; }
trap 'parar_tpm; parar_otro' EXIT

titulo "17. ATAQUE: un TPM sin certificado de su EK (un emulador cualquiera)"
mkdir -p "$D/tpm_sin_cert" "$D/disp_sin_cert"
otro_tpm "$D/tpm_sin_cert"
debe_fallar $N $P2 aprovisionar "$D/disp_sin_cert"

titulo "18. ATAQUE: un TPM certificado por un fabricante que no está entre las raíces"
SIGNET_FABRICANTE="$D/otro_fabricante" "$N2/fabricar_tpm.sh" "$D/tpm_otro" >/dev/null
mkdir -p "$D/disp_otro"
otro_tpm "$D/tpm_otro"
debe_fallar $N $P2 aprovisionar "$D/disp_otro"

titulo "19. ATAQUE: alguien interpuesto en el bus cambia la EK por una clave suya"
"$N2/fabricar_tpm.sh" "$D/tpm_bus" >/dev/null
mkdir -p "$D/disp_bus"
otro_tpm "$D/tpm_bus"
SIGNET_INTERPOSITOR=ek debe_fallar $N $P2 aprovisionar "$D/disp_bus"
echo "  Control, el mismo TPM sin nadie en medio:"
$N $P2 aprovisionar "$D/disp_bus" >/dev/null && echo "  ✓ aprovisiona"
parar_otro

titulo "20. ATAQUE: alguien en el bus cambia el valor del contador al leerlo"
echo "  (si colara, el módulo creería que ya está revocado y no subiría el contador)"
SIGNET_INTERPOSITOR=lecturas debe_fallar $N $P contador
echo "  Control, sin nadie en medio: contador = $($N $P contador)"

titulo "21. ATAQUE: alguien en el bus cambia un PCR al leerlo"
echo "  (si colara, el módulo daría por medido un arranque que no lo está)"
SIGNET_INTERPOSITOR=lecturas debe_fallar $N $P pcr 11
echo "  Control, sin nadie en medio: PCR 11 = $($N $P pcr 11 | cut -c1-16)…"

titulo "Fin: el núcleo funciona contra swtpm y los ataques fallan"
