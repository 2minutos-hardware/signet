# Tarea de la VM: llegan dos actualizaciones de Secure Boot firmadas con la
# KEK (dbx revoca la UKI v1; db añade una CA nueva) y se aplican; antes de
# reiniciar, el módulo vuelve a sellar S para el PCR 7 que habrá. Lo calcula
# él, con el registro del firmware y las variables nuevas.
# efi-updatevar usa «mount -l»: el de util-linux, no el de busybox.
export PATH=/usr/bin:/usr/sbin:/bin
export TPM2TOOLS_TCTI=device:/dev/tpmrm0
D=/salida/dispositivo
echo "  PCR 7 de este arranque: $(tpm2_pcrread sha256:7 | awk '$1 == "7" {print $3}')"
cp /sys/kernel/security/tpm0/binary_bios_measurements /salida/registro_eventos.bin 2>/dev/null
echo "  Antes de las actualizaciones:"
signet-arranque resellar $D | sed 's/^/  /'
chattr -i /sys/firmware/efi/efivars/dbx-* /sys/firmware/efi/efivars/db-* 2>/dev/null
if efi-updatevar -a -f /salida/dbx_uki_v1.auth dbx 2>/tmp/err; then
  echo "  ✓ dbx actualizado: lleva el hash de la UKI v1"
else
  echo "  ✗ no se ha podido actualizar dbx: $(cat /tmp/err)"
fi
if efi-updatevar -a -f /salida/db_ca_nueva.auth db 2>/tmp/err; then
  echo "  ✓ db actualizado: lleva una CA nueva"
else
  echo "  ✗ no se ha podido actualizar db: $(cat /tmp/err)"
fi
echo "  Después:"
signet-arranque resellar $D | sed 's/^/  /'
ls $D | tr '\n' ' ' | sed 's/^/  Blobs: /'; echo
