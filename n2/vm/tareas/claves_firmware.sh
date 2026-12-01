# Tarea de la VM, con el firmware en modo de configuración (sin PK): escribe
# db, dbx y KEK y, al final, la PK, que saca al firmware de ese modo y activa
# Secure Boot desde el siguiente arranque.
# efi-updatevar usa «mount -l»: el de util-linux, no el de busybox.
export PATH=/usr/bin:/usr/sbin:/bin
cd /salida/firmware
echo "  Antes: $(mokutil --sb-state 2>&1 | head -1)"
for v in db dbx KEK PK; do
  if efi-updatevar -f $v.auth $v 2>/tmp/err; then
    echo "  ✓ $v"
  else
    echo "  ✗ $v: $(cat /tmp/err)"
  fi
done
echo "  SetupMode: $(od -An -tu1 -j4 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c | tr -d ' ')"
