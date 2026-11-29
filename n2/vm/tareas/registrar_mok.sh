# Tarea de la VM: comprobar el entorno y registrar la MOK de la fundación.
# (Se ejecuta en la VM con sh, desde /app, después de la fase de arranque.)
echo "== Secure Boot: $(mokutil --sb-state 2>&1)"
echo "== TPM: $(ls /dev/tpm* 2>&1 | tr '\n' ' ')"
echo "== Tarjetas de sonido:"; cat /proc/asound/cards
if mokutil --test-key /salida/fundacion.der 2>&1 | grep -q "already enrolled"; then
  echo "== La MOK de la fundación ya está registrada"
  grep -q "^signet " /proc/modules && echo "== signet.ko cargado por el initramfs"
  dmesg | grep "signet:" | tail -1
else
  echo "== Sin la MOK, el initramfs no ha podido cargar signet.ko (véase arriba)"
  echo "== Pido registrar la MOK de la fundación (se confirma en MokManager)"
  printf 'signet-n2\nsignet-n2\n' | mokutil --import /salida/fundacion.der
  touch /tmp/reiniciar
fi
