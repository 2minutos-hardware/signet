#!/usr/bin/env bash
# Construye la VM de pruebas de N2 sin descargar nada: shim firmado de Ubuntu
# que arranca una UKI (kernel + initramfs + línea de órdenes en un solo EFI),
# el mismo kernel que el anfitrión, y un initramfs con busybox que monta /usr
# del anfitrión (solo lectura) por 9p para tener Python y tpm2-tools.
#
#   n2/vm/construir.sh          versión 1 de la UKI
#   VERSION=2 n2/vm/construir.sh   otra UKI (simula una actualización)
#
# Papeles y claves (claves/):
#   fundación  firma signet.ko y la UKI para Secure Boot (registrada como MOK)
#   autoridad  la distribución: aprueba cada UKI válida (su PCR 11 y su versión,
#              compartido/aprobaciones/) y revoca las antiguas; su clave pública
#              va compilada en signet.ko
#
# Necesita una copia legible del kernel en n2/vm/esp/vmlinuz (es solo de root):
#   sudo install -m 644 /boot/vmlinuz-$(uname -r) n2/vm/esp/vmlinuz
set -euo pipefail
VM="$(cd "$(dirname "$0")" && pwd)"
N2="$(dirname "$VM")"
K="${KVER:-$(uname -r)}"
MODS="/lib/modules/$K"
cd "$VM"
VERSION="${VERSION:-1}"
mkdir -p claves esp/EFI/BOOT compartido estado construccion

# -- 1. Clave de la «fundación» que firma signet.ko y la UKI (se registra como MOK)
# No se comparte con la VM: el atacante de dentro no puede firmar con ella.
# Sin el EKU 1.3.6.1.4.1.2312.16.1.2 («solo módulos»): con él, shim se niega a
# arrancar binarios firmados con el certificado (es lo que protege a las MOK de
# DKMS), y aquí también firma la UKI.
if [[ -f claves/fundacion.pem ]] && openssl x509 -in claves/fundacion.pem -noout \
     -ext extendedKeyUsage 2>/dev/null | grep -q 2312.16.1.2; then
  rm -f claves/fundacion.{key,pem,der}
fi
if [[ ! -f claves/fundacion.key ]]; then
  openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -keyout claves/fundacion.key -out claves/fundacion.pem \
    -subj "/CN=Fundacion signet (prototipo N2)/" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=digitalSignature" \
    -addext "extendedKeyUsage=codeSigning" 2>/dev/null
  openssl x509 -in claves/fundacion.pem -outform der -out claves/fundacion.der
  chmod 600 claves/fundacion.key
  echo "Clave de la fundación creada en $VM/claves"
fi
cp claves/fundacion.der compartido/fundacion.der
if [[ ! -f claves/autoridad.pem ]]; then
  openssl genrsa -out claves/autoridad.pem 2048 2>/dev/null
  chmod 600 claves/autoridad.pem
  echo "Clave de la autoridad (la distribución) creada en $VM/claves"
fi
openssl rsa -in claves/autoridad.pem -pubout -out claves/autoridad_pub.pem 2>/dev/null

# -- 2. signet.ko firmado ------------------------------------------------------------
make -s -C "$N2/modulo" KDIR="$MODS/build" AUTORIDAD="$VM/claves/autoridad.pem" 2>&1 | grep -v "compiler differs\|built by\|You are using\|pahole\|BTF" || true
cp "$N2/modulo/signet.ko" construccion/signet.ko
"$MODS/build/scripts/sign-file" sha512 claves/fundacion.key claves/fundacion.pem construccion/signet.ko
# Un signet.ko «modificado» (un byte de .modinfo cambiado) y sin firma válida.
python3 - construccion/signet.ko construccion/signet_modificado.ko <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
i = b.find(b"Reproductor .signet")
b[i] ^= 0x20                          # "reproductor": cambia un byte firmado
open(sys.argv[2], "wb").write(b)
PY
gcc -O2 -Wall -static -I"$N2/modulo" -o construccion/signet-arranque "$N2/arranque/signet_arranque.c"
# Herramienta del «atacante» de dentro: el núcleo de signet.ko en espacio de
# usuario, hablando directamente con /dev/tpmrm0.
make -s -C "$N2/pruebas" AUTORIDAD="$VM/claves/autoridad.pem"
cp "$N2/pruebas/prueba_nucleo" compartido/prueba_nucleo

# -- 3. initramfs ---------------------------------------------------------------
R=construccion/raiz
rm -rf "$R"; mkdir -p "$R"/{bin,lib64,lib/x86_64-linux-gnu,m,usr,app/signet,salida,proc,sys,dev,tmp,run,etc}
cp /usr/bin/busybox "$R/bin/busybox"
cp /lib64/ld-linux-x86-64.so.2 "$R/lib64/"
cp /usr/lib/x86_64-linux-gnu/{libc.so.6,libresolv.so.2} "$R/lib/x86_64-linux-gnu/"
# Algunas bibliotecas de /usr (BLAS de numpy, por ejemplo) se resuelven por
# los enlaces de /etc/alternatives: se copian los enlaces, no sus destinos.
cp -a /etc/alternatives "$R/etc/"
ORDEN=(
  kernel/fs/netfs/netfs kernel/net/9p/9pnet kernel/fs/9p/9p kernel/net/9p/9pnet_virtio
  kernel/sound/soundcore kernel/sound/core/snd kernel/sound/core/snd-timer
  kernel/sound/core/snd-pcm kernel/sound/core/snd-hwdep
  kernel/sound/hda/core/snd-intel-sdw-acpi kernel/sound/hda/core/snd-intel-dspcfg
  kernel/sound/hda/core/snd-hda-core kernel/sound/hda/common/snd-hda-codec
  kernel/sound/hda/codecs/snd-hda-codec-generic kernel/sound/hda/controllers/snd-hda-intel
  kernel/crypto/ecdsa_generic   # signet.ko comprueba con ella la cadena del certificado de la EK
)
: > "$R/m/orden"
for m in "${ORDEN[@]}"; do
  n="$(basename "$m")"
  zstd -q -d -f "$MODS/$m.ko.zst" -o "$R/m/$n.ko"   # la firma va dentro y sigue valiendo
  echo "$n" >> "$R/m/orden"
done
zstd -q -d -f "$MODS/kernel/sound/drivers/snd-aloop.ko.zst" -o "$R/m/snd-aloop.ko"
# Para el ataque del auricular Bluetooth falso (dos controladores virtuales).
zstd -q -d -f "$MODS/kernel/net/bluetooth/bluetooth.ko.zst" -o "$R/m/bluetooth.ko"
zstd -q -d -f "$MODS/kernel/drivers/bluetooth/hci_vhci.ko.zst" -o "$R/m/hci_vhci.ko"
cp construccion/signet.ko construccion/signet_modificado.ko "$R/m/"
cp construccion/signet-arranque "$R/bin/"
echo "$VERSION" > "$R/etc/signet-version"
# Intermedios de la cadena de la EK desde disco (en un Pluton, los de AMD y
# Microsoft). El de pruebas ya está en la NV del swtpm, pero así se prueba
# también este camino.
mkdir -p "$R/etc/signet/intermedios_tpm"
cp "$VM/claves/fabricante_tpm/intermedio.der" "$R/etc/signet/intermedios_tpm/"
cat > "$R/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin:/usr/bin:/usr/sbin HOME=/tmp PYTHONDONTWRITEBYTECODE=1
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
mount -t securityfs securityfs /sys/kernel/security
mount -t tmpfs tmp /tmp
mount -t tmpfs run /run
for m in $(cat /m/orden); do insmod /m/$m.ko || echo "!! no carga $m"; done
o=trans=virtio,version=9p2000.L,msize=262144
mount -t 9p -o $o,ro usr /usr
mount -t 9p -o $o,ro signet /app/signet
mount -t 9p -o $o salida /salida
echo "== signet-vm: arranque listo (UKI v$(cat /etc/signet-version)); lockdown: $(cat /sys/kernel/security/lockdown)"
# Prueba: simular el initramfs de una distribución con systemd, donde
# systemd-pcrphase mide enter-initrd (y lo apunta en su registro) antes que
# nadie, y leave-initrd al salir. Con "sin-salida", no cierra la fase.
fase_systemd() {
  d=$(printf %s "$1" | sha256sum | cut -c1-64)
  TPM2TOOLS_TCTI=device:/dev/tpmrm0 tpm2_pcrextend 11:sha256=$d
  mkdir -p /run/log/systemd
  printf '\036{"pcr":11,"digests":[{"hashAlg":"sha256","digest":"%s"}],"content_type":"systemd","content":{"string":"%s","eventType":"phase"}}\n' \
    "$d" "$1" >> /run/log/systemd/tpm2-measure.log
  echo "  (simulado) systemd-pcrphase: $1"
}
[ -f /salida/simular_systemd ] && fase_systemd enter-initrd
# Fase de arranque de .signet, antes de que corra nada más. Pase lo que pase,
# signet-arranque cierra la fase (PCR 11 += "leave-initrd").
if insmod /m/signet.ko 2>/tmp/err; then
  if [ -f /salida/aprovisionar ]; then
    mkdir -p /salida/dispositivo
    signet-arranque aprovisionar /salida/dispositivo /salida/aprobaciones
    rc=$?
    # La marca se quita solo si ha ido bien: si el arranque no estaba medido,
    # consola.py lo repite y hay que volver a intentarlo.
    [ $rc -eq 0 ] && rm -f /salida/aprovisionar
  elif [ -f /salida/dispositivo/o.pub ]; then
    signet-arranque cargar /salida/dispositivo /salida/aprobaciones /salida/revocacion.rev
    rc=$?
  else
    signet-arranque cerrar
    rc=$?
  fi
  if [ $rc -eq 3 ]; then
    # El firmware no ha medido este arranque (pasa a veces con swtpm): la VM no
    # sirve para la prueba. consola.py lo ve y repite el arranque.
    echo "== signet-vm: arranque sin medidas"
    poweroff -f
  fi
else
  echo "  ✗ signet.ko no carga: $(cat /tmp/err)"
fi
if [ -f /salida/simular_systemd ] && ! grep -q sin-salida /salida/simular_systemd; then
  fase_systemd leave-initrd
fi
if [ -f /salida/tarea.sh ]; then
  cd /app && sh /salida/tarea.sh 2>&1
else
  echo "== signet-vm: sin tarea; abro una consola"; setsid cttyhack sh
fi
echo "== signet-vm: fin de la tarea"
sync
if [ -f /tmp/reiniciar ]; then reboot -f; else poweroff -f; fi
INIT
chmod +x "$R/init"
# Reproducible: mismas fechas y mismo orden, para que la misma versión dé la
# misma UKI (y el mismo PCR 11).
find "$R" -exec touch -h -d @0 {} +
(cd "$R" && find . | LC_ALL=C sort | cpio -o -H newc --quiet --reproducible) > construccion/initrd.img

# -- 4. Partición EFI (QEMU la sirve como FAT desde este directorio) ----------------
if [[ ! -r esp/vmlinuz ]]; then
  echo
  echo "Falta el kernel. Ejecutad:"
  echo "  sudo install -m 644 /boot/vmlinuz-$K $VM/esp/vmlinuz"
  exit 3
fi
cp /usr/lib/shim/shimx64.efi.signed.latest esp/EFI/BOOT/BOOTX64.EFI
cp /usr/lib/shim/mmx64.efi esp/EFI/BOOT/mmx64.efi
rm -rf esp/EFI/ubuntu esp/EFI/BOOT/grub.cfg esp/initrd.img esp/arranque.cfg
# Sin lockdown=: signet-arranque lo sube a confidentiality desde el initramfs.
CMDLINE="console=ttyS0,115200 loglevel=4"
uki() {   # salida  línea_de_órdenes
  # .signet: la versión, para que el módulo pueda aprobar la UKI él mismo
  # (autoaprobación); no la mide systemd-stub, así que no cambia el PCR 11.
  ukify build --linux esp/vmlinuz --initrd construccion/initrd.img \
    --section ".signet:version=$VERSION" \
    --cmdline "$2" --uname "$K" --os-release "@/etc/os-release" \
    --signtool sbsign --secureboot-private-key claves/fundacion.key \
    --secureboot-certificate claves/fundacion.pem --output "$1" >/dev/null 2>&1
}
# La UKI de esta versión: shim la carga en lugar de GRUB (como grubx64.efi).
uki "construccion/uki_v$VERSION.efi" "$CMDLINE"
cp "construccion/uki_v$VERSION.efi" esp/EFI/BOOT/grubx64.efi
# La autoridad (la distribución) publica su aprobación, genérica: el PCR 11 que
# dejará esta UKI en enter-initrd (systemd-measure) y su número de versión.
# Con SIN_APROBACION=1 no hay aprobación: el dispositivo tendrá que aprobar la
# UKI él mismo (signet-arranque aprobar-uki), porque la firma la fundación.
mkdir -p compartido/aprobaciones
if [[ "${SIN_APROBACION:-0}" != 1 ]]; then
  python3 "$N2/firmar_estado.py" aprobar --clave claves/autoridad.pem --version "$VERSION" \
    --uki "construccion/uki_v$VERSION.efi" -o "compartido/aprobaciones/v$VERSION.apr"
fi
# Para los ataques: una UKI con otra línea de órdenes (lockdown=integrity),
# firmada para Secure Boot por la fundación, pero que la autoridad no ha aprobado.
uki construccion/uki_integrity.efi "console=ttyS0,115200 loglevel=4 lockdown=integrity"
# Y una UKI sin firmar para Secure Boot.
cp "construccion/uki_v$VERSION.efi" construccion/uki_sin_firmar.efi
sbattach --remove construccion/uki_sin_firmar.efi >/dev/null

# -- 5. Firmware: variables con las claves de Microsoft y Secure Boot activado ------
# Firmware nuevo en modo de configuración (sin claves): la demo empieza poniendo
# las nuestras (PK y KEK propias; db y dbx de Microsoft, para que arranque el
# shim de Ubuntu), con las que luego se firman actualizaciones de dbx.
if [[ ! -f estado/OVMF_VARS.fd ]]; then
  cp /usr/share/OVMF/OVMF_VARS_4M.fd estado/OVMF_VARS.fd
  ./claves_firmware.sh compartido/firmware >/dev/null
fi

echo "VM construida en $VM (kernel $K, UKI v$VERSION)"
