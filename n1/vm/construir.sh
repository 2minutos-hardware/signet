#!/usr/bin/env bash
# Construye la VM ARM de N1: TF-A + OP-TEE (mundo seguro) + U-Boot + Linux
# (mundo normal) para QEMU `virt` con TrustZone. Véase n1/LEEME.md.
#
#   n1/vm/construir.sh
set -euo pipefail
VM="$(cd "$(dirname "$0")" && pwd)"
N1="$(dirname "$VM")"
F="$N1/fuentes"
C="$N1/construccion"
CLAVES="$N1/claves"
X=aarch64-linux-gnu-
J="-j$(nproc)"
mkdir -p "$CLAVES" "$C" "$VM/compartido"

# -- Claves: la de la fundación firma la TA; OP-TEE solo carga TA firmadas con
#    ella (y no con la clave de pruebas pública del repositorio de OP-TEE).
[[ -f "$CLAVES/fundacion_ta.pem" ]] || { openssl genrsa -out "$CLAVES/fundacion_ta.pem" 2048 2>/dev/null; chmod 600 "$CLAVES/fundacion_ta.pem"; }
[[ -f "$CLAVES/atacante_ta.pem" ]] || openssl genrsa -out "$CLAVES/atacante_ta.pem" 2048 2>/dev/null

echo "== OP-TEE OS (con el parche de Signet: semilla del generador con RNDRRS)"
# Por defecto, OP-TEE siembra su generador en QEMU con el reloj del arranque,
# que se repite de un arranque a otro (salían claves de dispositivo iguales).
PARCHE="$VM/parches/optee_os-rndr.patch"
if ! git -C "$F/optee_os" apply --reverse --check "$PARCHE" 2>/dev/null; then
  git -C "$F/optee_os" apply "$PARCHE"
fi
make -s $J -C "$F/optee_os" O="$C/optee_os" CROSS_COMPILE=$X CROSS_COMPILE64=$X \
  PLATFORM=vexpress-qemu_armv8a CFG_ARM64_core=y CFG_USER_TA_TARGETS=ta_arm64 \
  CFG_ARM_GICV3=y CFG_TEE_CORE_LOG_LEVEL=2 TA_PUBLIC_KEY="$CLAVES/fundacion_ta.pem"

echo "== TF-A (BL32 = OP-TEE, BL33 = U-Boot de Ubuntu)"
OP="$C/optee_os/core"
make -s $J -C "$F/tf-a" CROSS_COMPILE=$X PLAT=qemu QEMU_USE_GIC_DRIVER=QEMU_GICV3 \
  BL32_RAM_LOCATION=tdram SPD=opteed BL32="$OP/tee-header_v2.bin" \
  BL32_EXTRA1="$OP/tee-pager_v2.bin" BL32_EXTRA2="$OP/tee-pageable_v2.bin" \
  BL33=/usr/lib/u-boot/qemu_arm64/u-boot.bin BUILD_BASE="$C/tf-a" all fip >/dev/null
T="$C/tf-a/qemu/release"
rm -f "$C/flash.bin"
dd if="$T/bl1.bin" of="$C/flash.bin" bs=4096 conv=notrunc status=none
dd if="$T/fip.bin" of="$C/flash.bin" seek=64 bs=4096 conv=notrunc status=none   # 0x40000

echo "== TA de .signet (firmada por la fundación) y una modificada (firmada por el atacante)"
make -s -C "$N1/ta" CROSS_COMPILE=$X TA_DEV_KIT_DIR="$C/optee_os/export-ta_arm64" \
  TA_SIGN_KEY="$CLAVES/fundacion_ta.pem" O="$C/ta"
make -s -C "$N1/ta" CROSS_COMPILE=$X TA_DEV_KIT_DIR="$C/optee_os/export-ta_arm64" \
  TA_SIGN_KEY="$CLAVES/atacante_ta.pem" O="$C/ta_atacante" CFG_TEE_TA_LOG_LEVEL=3
UUID=5e110000-5e11-4a00-8000-000000000001
cp "$C/ta_atacante/$UUID.ta" "$VM/compartido/ta_atacante.ta"

echo "== Cliente del mundo normal"
mkdir -p "$C/cliente"
${X}gcc -O2 -Wall -static -I"$N1/ta/include" -I"$F/optee_client/libteec/include" \
  -o "$C/cliente/signet-n1" "$N1/cliente/signet_n1.c" "$C/optee_client/libteec/libteec.a" -lpthread 2>/dev/null

echo "== initramfs"
R="$C/raiz"
rm -rf "$R"; mkdir -p "$R"/{bin,sbin,usr/bin,lib/optee_armtz,proc,sys,dev,tmp,salida}
dpkg-deb --fsys-tarfile "$F/debs/busybox-static_"*_arm64.deb | tar -x -C "$C" ./usr/bin/busybox-static
cp "$C/usr/bin/busybox-static" "$R/bin/busybox"
cp "$C/optee_client/tee-supplicant/tee-supplicant" "$R/sbin/"
cp "$C/cliente/signet-n1" "$R/usr/bin/"
cp "$C/ta/$UUID.ta" "$R/lib/optee_armtz/"
cat > "$R/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin:/sbin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t 9p -o trans=virtio,version=9p2000.L,msize=262144 salida /salida
mkdir -p /tmp/ta /salida/tee
cp /lib/optee_armtz/*.ta /tmp/ta/
# El almacenamiento seguro de OP-TEE va cifrado (con la clave del chip) en
# /salida/tee; tee-supplicant solo mueve esos bloques cifrados.
tee-supplicant -f /salida/tee -l /tmp/ta -d
sleep 1
echo "== signet-n1: arranque listo ($(cat /proc/sys/kernel/osrelease), sin Secure Boot ni lockdown)"
[ -f /salida/tarea.sh ] && sh /salida/tarea.sh 2>&1
echo "== signet-n1: fin de la tarea"
sync
poweroff -f
INIT
chmod +x "$R/init"
find "$R" -exec touch -h -d @0 {} +
(cd "$R" && find . | LC_ALL=C sort | cpio -o -H newc --quiet --reproducible) | gzip -n > "$C/initrd.cpio.gz"

[[ -f "$C/linux/arch/arm64/boot/Image" ]] || { echo "Falta el kernel: véase n1/LEEME.md"; exit 3; }
echo "VM N1 construida en $C"
