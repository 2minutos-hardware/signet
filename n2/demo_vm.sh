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
filtrar() {
  awk '
    /\[consola\]/ { print; fflush(); next }
    /arranque listo/ { p = 1; sub(/.*== signet-vm: /, "  [VM] "); print; fflush(); next }
    /fin de la tarea/ { p = 0; next }
    p && !/^[[:space:]]*$/ && !/esys/ && !/TPM error/ { print; fflush() }'
}
vm() {
  local tarea="$1"; shift
  cp "$VM/tareas/$tarea" "$C/tarea.sh"
  python3 "$VM/consola.py" "$@" 2>&1 | filtrar
}
# R, la llave de otra persona (Luis), para la reventa; igual que B.
vm_r() {
  local tarea="$1"; shift
  cp "$VM/tareas/$tarea" "$CR/tarea.sh"
  python3 "$VM/consola.py" --tpm tpm_r --compartido "$CR" --vars OVMF_VARS_r.fd \
    --uki "$U/uki_v2.efi" "$@" 2>&1 | sed 's/signet-vm: arranque listo/signet-vm: [R] arranque listo/' | filtrar
}
# B, el segundo dispositivo (emparejamiento): su TPM, su carpeta compartida y
# una copia del firmware (con la MOK ya registrada); arranca con la UKI v2.
CB="$VM/compartido_b"
CR="$VM/compartido_r"
vm_b() {
  local tarea="$1"; shift
  cp "$VM/tareas/$tarea" "$CB/tarea.sh"
  python3 "$VM/consola.py" --tpm tpm_b --compartido "$CB" --vars OVMF_VARS_b.fd \
    --uki "$U/uki_v2.efi" "$@" 2>&1 | sed 's/signet-vm: arranque listo/signet-vm: [B] arranque listo/' | filtrar
}

[[ -r "$VM/esp/vmlinuz" ]] || { echo "Antes: n2/vm/construir.sh"; exit 1; }

titulo "0. Firmware y TPM nuevos; UKI v1 y signet.ko firmados"
rm -rf "$VM/estado" "$C"
"$VM/construir.sh" | tail -1

titulo "0b. El fabricante pone sus claves de Secure Boot (PK y KEK propias; db y dbx de Microsoft)"
vm claves_firmware.sh

titulo "1. La fundación registra su clave (MOK) para firmar signet.ko y las UKI"
vm registrar_mok.sh --clave-mok signet-n2 --instalacion

titulo "2. Primer arranque con el módulo: el initramfs aprovisiona el dispositivo"
touch "$C/aprovisionar"
vm aprovisionar.sh
$S n2-dispositivo "$C/dispositivo" --nombre "VM de Ana"

titulo "3. La tienda (fuera de la VM) vende un estreno que exige N2"
$S discografica "$C/discografica" --clave-revocaciones "$VM/claves/tienda.pem" >/dev/null
cp "$C/discografica/firma.pub" "$C/firma.pub"
$S cancion-demo "$C/original.wav" >/dev/null
$S masterizar "$C/original.wav" -o "$C/master" --titulo "Estreno exclusivo" \
  --artista "Grupo Demo" --nivel-minimo N2
$S vender "$C/master" --discografica "$C/discografica" \
  --publica "$C/dispositivo/publica.pem" -o "$C/cancion.signet"
echo "  La misma canción sin comprimir (PCM), para comparar y probar ese camino del módulo:"
$S masterizar "$C/original.wav" -o "$C/master_pcm" --titulo "Estreno exclusivo (PCM)" \
  --artista "Grupo Demo" --nivel-minimo N2 --codec pcm_s16le
$S vender "$C/master_pcm" --discografica "$C/discografica" \
  --publica "$C/dispositivo/publica.pem" -o "$C/cancion_pcm.signet" >/dev/null
$S masterizar "$C/original.wav" -o "$C/master_sin_bt" --titulo "Estreno sin Bluetooth" \
  --artista "Grupo Demo" --nivel-minimo N2 --sin-bluetooth >/dev/null
$S vender "$C/master_sin_bt" --discografica "$C/discografica" \
  --publica "$C/dispositivo/publica.pem" -o "$C/cancion_sin_bt.signet" >/dev/null
echo "  Tamaño del archivo: FLAC $(du -k "$C/cancion.signet" | cut -f1) KiB, PCM $(du -k "$C/cancion_pcm.signet" | cut -f1) KiB"

titulo "4. Arranque normal (UKI v1): suena, y los ataques desde dentro fallan"
vm reproducir.sh

titulo "5. Lo que llegó a los altavoces de la VM lleva la marca del dispositivo"
$S detectar --discografica "$C/discografica" "$C/altavoces.wav" --dispositivos "$C/dispositivo" --original "$C/original.wav"
$S grabar "$C/altavoces.wav" "$C/grabacion_analogica.wav" >/dev/null
echo "  Tras grabarlo en analógico (simulado):"
$S detectar --discografica "$C/discografica" "$C/grabacion_analogica.wav" --dispositivos "$C/dispositivo" | tail -2
echo "  Control, la canción original:"
$S detectar --discografica "$C/discografica" "$C/original.wav" --dispositivos "$C/dispositivo" | tail -1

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
"/lib/modules/${KVER:-$(uname -r)}/build/scripts/sign-file" sha512 "$VM/claves/atacante.key" \
  "$VM/claves/atacante.pem" "$C/signet_atacante.ko"
# Sobre una copia del firmware, para no estropear la VM de la demo.
vm mok_atacante.sh --vars OVMF_VARS_atacante.fd --clave-mok atacante

titulo "10b. ATAQUE: la MOK del dueño ya estaba registrada al instalar Signet (otro TPM)"
# El firmware del paso 10 (con la MOK del atacante) y un TPM nuevo: un equipo
# donde el dueño registró su MOK antes de instalar Signet.
CM="$VM/compartido_m"
rm -rf "$CM" "$VM/estado/tpm_m"
mkdir -p "$CM"
cp -r "$C/aprobaciones" "$CM/"
touch "$CM/aprovisionar"
cp "$VM/tareas/aprovisionar_mok.sh" "$CM/tarea.sh"
python3 "$VM/consola.py" --tpm tpm_m --compartido "$CM" --vars OVMF_VARS_atacante.fd 2>&1 |
  sed 's/signet-vm: arranque listo/signet-vm: [M] arranque listo/' | filtrar
rm -rf "$CM" "$VM/estado/tpm_m"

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

titulo "14. La plataforma revoca la UKI v1 en dbx y añade una CA nueva a db; antes de reiniciar, el módulo vuelve a sellar S"
"$VM/revocar_en_dbx.sh" "$U/uki_v1.efi" "$C/dbx_uki_v1.auth"
"$VM/anadir_a_db.sh" "$C/db_ca_nueva.auth"
vm actualizar_dbx.sh

titulo "15. Arranque tras la actualización: el PCR 7 ha cambiado, y S se abre con el O previsto"
vm arranque_alterado.sh

titulo "16. ATAQUE: arrancar la UKI v1, que ahora está en dbx"
vm arranque_alterado.sh --uki "$U/uki_v1.efi" --tiempo 120

titulo "17. AUTOAPROBACIÓN: la UKI v3 llega firmada por la fundación, sin aprobación de la autoridad"
SIN_APROBACION=1 VERSION=3 "$VM/construir.sh" | tail -1
echo "  Aprobaciones de la autoridad: $(ls "$C/aprobaciones" | tr '\n' ' ')(ninguna para la v3)"
cp "$U/uki_v3.efi" "$C/uki_v3.efi"
# Para los ataques: la misma UKI firmada por otra clave, y con un byte cambiado.
cp "$U/uki_v3.efi" "$C/uki_atacante.efi"
sbattach --remove "$C/uki_atacante.efi" >/dev/null
sbsign --key "$VM/claves/atacante.key" --cert "$VM/claves/atacante.pem" \
  --output "$C/uki_atacante.efi" "$C/uki_atacante.efi" 2>/dev/null
python3 "$VM/cambiar_cmdline.py" "$U/uki_v3.efi" "$C/uki_modificada.efi"
echo "  Con el sistema aún en la UKI v2, el módulo aprueba la v3 él mismo:"
vm autoaprobar.sh --uki "$U/uki_v2.efi"
echo
echo "  Arranque con la UKI v3:"
vm arranque_alterado.sh

titulo "18. EMPAREJAR: B, otro dispositivo del mismo dueño (con su propio TPM), recibe una copia"
rm -rf "$CB" "$VM/estado/tpm_b" "$VM/estado/OVMF_VARS_b.fd" "$C/emparejar"
mkdir -p "$CB" "$C/emparejar/B"
cp -r "$C/aprobaciones" "$CB/"
cp "$C/cancion.signet" "$C/firma.pub" "$CB/"
cp "$VM/estado/OVMF_VARS.fd" "$VM/estado/OVMF_VARS_b.fd"
touch "$CB/aprovisionar"
echo "  Ana pone el PIN de su llave, y la llave da su identidad:"
vm poner_pin.sh
mkdir -p "$C/emparejar/L" "$CB/llave"
for f in identidad.der k.pub d.pub d.crea k.crea; do cp "$C/dispositivo/$f" "$C/emparejar/L/"; done
cp "$C/emparejar/L/"* "$CB/llave/"
echo
echo "  B se aprovisiona, da su identidad (la EK de su TPM, con su certificado) y le"
echo "  pone un reto a la llave (atestación en los dos sentidos):"
vm_b identidad.sh
$S n2-dispositivo "$CB/dispositivo" --nombre "Coche de Ana (B)"
echo "  La tienda da de alta la clave de marca de B (cifrada para su D):"
$S alta-marca --discografica "$C/discografica" --publica "$CB/dispositivo/publica.pem" \
  -o "$CB/dispositivo/marca.bin" | sed 's/^/  /'
for f in identidad.der k.pub d.pub d.crea k.crea; do cp "$CB/dispositivo/$f" "$C/emparejar/B/"; done
cp "$CB/reto_para_llave.bin" "$C/emparejar/reto_de_b.bin"
echo
echo "  La llave comprueba la EK de B y le pone un reto (firmado con su S), y"
echo "  resuelve el de B:"
vm reto.sh
cp "$C/emparejar/reto.bin" "$CB/"
cp "$C/emparejar/atest_llave_b.bin" "$CB/atest_llave.bin"
echo
echo "  B comprueba a la llave y, solo entonces, atestigua para ella que sus claves"
echo "  son de Signet:"
vm_b atestar.sh
cp "$CB/atestacion.bin" "$C/emparejar/"
echo
echo "  La llave comprueba a B y le copia la licencia:"
vm copiar.sh
cp "$C/emparejar/licencia_b.bin" "$CB/"

titulo "19. B reproduce la compra con su copia; lo que suena lleva la marca de B"
vm_b reproducir_copia.sh
$S detectar --discografica "$C/discografica" "$CB/altavoces.wav" --dispositivos "$C/dispositivo" "$CB/dispositivo" \
  --original "$C/original.wav" | tail -4

titulo "20. B devuelve su copia: ya no la abre, ni con el archivo guardado de antes"
vm_b liberar.sh
cp "$CB/recibo.bin" "$C/emparejar/"

titulo "21. La llave desempareja a B con su recibo"
vm desemparejar.sh

titulo "22. REVENTA: Ana vende la canción a Luis, que tiene su propia llave (R)"
rm -rf "$CR" "$VM/estado/tpm_r" "$VM/estado/OVMF_VARS_r.fd"
mkdir -p "$CR" "$C/emparejar/R"
cp -r "$C/aprobaciones" "$CR/"
cp "$C/cancion.signet" "$C/firma.pub" "$CR/"
cp "$VM/estado/OVMF_VARS.fd" "$VM/estado/OVMF_VARS_r.fd"
touch "$CR/aprovisionar"
mkdir -p "$CR/llave"
cp "$C/emparejar/L/"* "$CR/llave/"
echo "  La llave de Luis se aprovisiona, da su identidad y le pone un reto a la de Ana:"
vm_r identidad.sh
$S n2-dispositivo "$CR/dispositivo" --nombre "Luis (R)"
$S alta-marca --discografica "$C/discografica" --publica "$CR/dispositivo/publica.pem" \
  -o "$CR/dispositivo/marca.bin" >/dev/null
for f in identidad.der k.pub d.pub d.crea k.crea; do cp "$CR/dispositivo/$f" "$C/emparejar/R/"; done
cp "$CR/reto_para_llave.bin" "$C/emparejar/reto_de_r.bin"
echo
echo "  La llave de Ana le pone un reto y resuelve el de Luis:"
vm reto_r.sh
cp "$C/emparejar/reto_r.bin" "$CR/reto.bin"
cp "$C/emparejar/atest_llave_r.bin" "$CR/atest_llave.bin"
echo
echo "  La llave de Luis comprueba la de Ana, y luego atestigua para ella:"
vm_r atestar.sh
cp "$CR/atestacion.bin" "$C/emparejar/atestacion_r.bin"
echo
echo "  La llave de Ana se la vende:"
vm vender.sh
cp "$C/emparejar/licencia_r.bin" "$CR/"

titulo "23. Luis la reproduce con su licencia; lo que suena lleva su marca"
vm_r reproducir_vendida.sh
$S detectar --discografica "$C/discografica" "$CR/altavoces.wav" --dispositivos "$C/dispositivo" "$CR/dispositivo" \
  --original "$C/original.wav" | tail -4

titulo "24. ROBO: la tienda revoca la llave de Luis, y las llaves lo aplican"
echo "  (Luis prueba con su frase que es el dueño: véase n2/pruebas/prueba_emparejar.sh)"
ID_R=$(python3 -c "import json; print(json.load(open('$CR/dispositivo/config.json'))['id'])")
python3 - "$C/discografica" "$ID_R" <<'PY'
import sys
from signet import tienda
from signet.__main__ import _clave_firma
tienda.revocar(sys.argv[1], _clave_firma(sys.argv[1]), "luis", [sys.argv[2]], "robo")
print(f"  ✓ llave {sys.argv[2]} revocada por robo: lista de revocaciones n.º 1")
PY
echo "  La tienda vende a Ana una canción nueva, que lleva la lista y la exige:"
$S vender "$C/master" --discografica "$C/discografica" \
  --publica "$C/dispositivo/publica.pem" -o "$C/cancion3.signet"
vm revocaciones.sh
echo
echo "  La llave robada, sin la lista, resuelve un reto de la de Ana para venderle algo;"
echo "  pero en cuanto ve la lista, no atestigua para recibir nada:"
cp "$C/discografica/lista.sgl" "$CR/"
vm_r revocada_r.sh
cp "$CR/atest_emisor.bin" "$C/emparejar/atest_r_emisor.bin"
echo
echo "  La llave de Ana, antes de recibir nada de la robada, la comprueba:"
vm comprobar_r.sh

titulo "Fin"
