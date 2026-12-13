# Tarea de la VM: reproducción N2 y ataques desde dentro. La fase de arranque
# (cargar S y cerrar) ya la ha hecho el initramfs con signet-arranque.
D=/salida/dispositivo
export TPM2TOOLS_TCTI=device:/dev/tpmrm0 PYTHONPATH=/app
titulo() { echo; echo "━━━ $* ━━━"; }

titulo "Reproducir el estreno (exige N2) a través del módulo"
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo $D --confianza /salida/firma.pub

titulo "La misma canción sin comprimir (PCM): también suena"
python3 -m signet n2-reproducir /salida/cancion_pcm.signet --dispositivo $D --confianza /salida/firma.pub | tail -1

titulo "ATAQUE: desprecintar S tras el cierre, con la aprobación local (está en disco)"
cd /tmp
/salida/prueba_nucleo /dev/tpmrm0 desprecintar $D $D/locales/v1.apr.apl 2>&1 | sed 's/^/  /'
echo "  (0x1c4: el PCR 11 ya no está en enter-initrd, así que la aprobación no vale)"

titulo "ATAQUE: usar la clave del dispositivo sin S para abrir la licencia"
python3 -c "
from signet import formato
c, t, _, _ = formato.leer('/salida/cancion.signet')
open('/tmp/lic', 'wb').write(formato.unb64(c['licencia']['clave_envuelta']))
print(formato.etiqueta(formato.reglas_binarias(c, len(t)))[:-1].decode())" > etiqueta
tpm2_createprimary -Q -C o -G ecc256:null:aes128cfb \
  -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt" -c p.ctx
tpm2_load -Q -C p.ctx -u $D/d.pub -r $D/d.priv -c d.ctx
tpm2_rsadecrypt -c d.ctx -s oaep -l "$(cat etiqueta)" -o robada /tmp/lic 2>err && echo "  ‼ CLAVE ROBADA" \
  || echo "  ✓ el TPM se niega: $(tail -1 err)"

titulo "ATAQUE: leer la memoria del kernel (root, lockdown confidentiality)"
head -c 16 /proc/kcore >/dev/null 2>err && echo "  ‼ /proc/kcore legible" || echo "  ✓ /proc/kcore: $(cat err)"
head -c 16 /dev/mem >/dev/null 2>err && echo "  ‼ /dev/mem legible" || echo "  ✓ /dev/mem: $(cat err)"

titulo "ATAQUE: modificar una trama de audio y mandarla al módulo"
cd /app
python3 - <<'PY'
from signet import formato, n2
cab, tramas, _, _ = formato.leer("/salida/cancion.signet")
d = "/salida/dispositivo"
m = n2.Modulo()
m.abrir(open(d + "/d.pub", "rb").read(), open(d + "/d.priv", "rb").read(),
        formato.unb64(cab["licencia"]["clave_envuelta"]),
        formato.reglas_binarias(cab, len(tramas)), marca=formato.unb64(cab["licencia"]["marca"]))
t = bytearray(tramas[0]); t[100] ^= 1
try:
    m.escribir_trama(bytes(t)); print("  ‼ trama modificada aceptada")
except n2.ErrorModulo as e:
    print("  ✓ rechazada:", e)
PY

titulo "ATAQUE: reproducir sin la clave de marca (para que suene sin marca)"
python3 - <<'PY'
from signet import formato, n2
cab, tramas, _, _ = formato.leer("/salida/cancion.signet")
d = "/salida/dispositivo"
m = n2.Modulo()
try:
    m.abrir(open(d + "/d.pub", "rb").read(), open(d + "/d.priv", "rb").read(),
            formato.unb64(cab["licencia"]["clave_envuelta"]),
            formato.reglas_binarias(cab, len(tramas)))
    print("  ‼ abierta sin clave de marca")
except n2.ErrorModulo as e:
    print("  ✓ rechazado:", e)
PY

titulo "ATAQUE: cambiar la cabecera FLAC, que va en claro, de una trama"
python3 - <<'PY'
from signet import formato, n2
cab, tramas, _, _ = formato.leer("/salida/cancion.signet")
d = "/salida/dispositivo"
m = n2.Modulo()
m.abrir(open(d + "/d.pub", "rb").read(), open(d + "/d.priv", "rb").read(),
        formato.unb64(cab["licencia"]["clave_envuelta"]),
        formato.reglas_binarias(cab, len(tramas)), marca=formato.unb64(cab["licencia"]["marca"]))
t = bytearray(tramas[0]); t[13 + 3] ^= 0x10      # canales: L/R -> otro modo estéreo
try:
    m.escribir_trama(bytes(t)); print("  ‼ cabecera FLAC modificada aceptada")
except n2.ErrorModulo as e:
    print("  ✓ rechazada:", e)
PY

titulo "ATAQUE: hacer pasar el FLAC por PCM (quitar el indicador del códec en las reglas)"
python3 - <<'PY'
from signet import formato, n2
cab, tramas, _, _ = formato.leer("/salida/cancion.signet")
cab["audio"]["codec"] = "pcm_s16le"
d = "/salida/dispositivo"
m = n2.Modulo()
try:
    m.abrir(open(d + "/d.pub", "rb").read(), open(d + "/d.priv", "rb").read(),
            formato.unb64(cab["licencia"]["clave_envuelta"]),
            formato.reglas_binarias(cab, len(tramas)))
    print("  ‼ aceptadas")
except n2.ErrorModulo as e:
    print("  ✓ rechazado:", e)
PY

titulo "ATAQUE: rebajar el nivel mínimo en las reglas (N2 -> N3)"
python3 - <<'PY'
from signet import formato, n2
cab, tramas, _, _ = formato.leer("/salida/cancion.signet")
cab["reglas"]["nivel_minimo"] = "N3"
d = "/salida/dispositivo"
m = n2.Modulo()
try:
    m.abrir(open(d + "/d.pub", "rb").read(), open(d + "/d.priv", "rb").read(),
            formato.unb64(cab["licencia"]["clave_envuelta"]),
            formato.reglas_binarias(cab, len(tramas)))
    print("  ‼ aceptadas")
except n2.ErrorModulo as e:
    print("  ✓ rechazado:", e)
PY

titulo "ATAQUE: sacar el audio por snd-aloop para grabarlo en digital"
insmod /m/snd-aloop.ko
grep -i loopback /proc/asound/cards | head -1
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo $D \
  --confianza /salida/firma.pub --tarjeta 1 | tail -1

titulo "ATAQUE: sacar por Bluetooth un lanzamiento que no lo permite"
python3 - <<'PY'
import socket
from signet import formato, n2
cab, tramas, _, _ = formato.leer("/salida/cancion_sin_bt.signet")
d = "/salida/dispositivo"
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)   # las reglas se miran antes
m = n2.Modulo()
try:
    m.abrir(open(d + "/d.pub", "rb").read(), open(d + "/d.priv", "rb").read(),
            formato.unb64(cab["licencia"]["clave_envuelta"]),
            formato.reglas_binarias(cab, len(tramas)), bt_fd=s.fileno(),
            marca=formato.unb64(cab["licencia"]["marca"]))
    print("  ‼ aceptado")
except n2.ErrorModulo as e:
    print("  ✓ rechazado:", e)
PY

titulo "ATAQUE: un auricular Bluetooth falso con controladores virtuales (btvirt)"
insmod /m/bluetooth.ko 2>/dev/null; insmod /m/hci_vhci.ko 2>/dev/null
btvirt -l2 >/tmp/btvirt.log 2>&1 &
sleep 3
if pgrep btvirt >/dev/null; then
  echo "  ‼ btvirt funciona con lockdown=confidentiality: hay que probar aquí el rechazo del módulo"
else
  echo "  ✓ btvirt no puede crear sus controladores: los configura por debugfs, que"
  echo "    lockdown=confidentiality bloquea. (El módulo además rechaza cualquier"
  echo "    controlador virtual; eso no se puede ejercitar en esta VM.)"
fi
pkill btvirt 2>/dev/null

titulo "ATAQUE: cambiar signet.ko por uno modificado"
rmmod signet
insmod /m/signet_modificado.ko 2>&1 | sed 's/^/  /' || true
echo "  Con el original otra vez, S ya no se puede recuperar en este arranque:"
insmod /m/signet.ko
signet-arranque cargar $D /salida/aprobaciones
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo $D --confianza /salida/firma.pub | tail -1
