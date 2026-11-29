# Tarea de la VM: el dueño registra una MOK suya y firma con ella un signet.ko
# modificado. El kernel lo acepta, pero el PCR 14 ha cambiado y S no sale.
export TPM2TOOLS_TCTI=device:/dev/tpmrm0 PYTHONPATH=/app
D=/salida/dispositivo
if mokutil --test-key /salida/atacante.der 2>&1 | grep -q "already enrolled"; then
  echo "  La MOK del atacante está registrada (arriba, el initramfs ya no ha podido cargar S)"
  rmmod signet 2>/dev/null
  if insmod /salida/signet_atacante.ko 2>/tmp/err; then
    echo "  ! el kernel acepta el signet.ko modificado firmado por el atacante"
  else
    echo "  ✗ signet_atacante.ko no carga: $(cat /tmp/err)"; exit 0
  fi
  signet-arranque cargar $D /salida/aprobaciones
  python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo $D --confianza /salida/firma.pub | tail -1
else
  echo "  El atacante pide registrar su MOK"
  printf 'atacante\natacante\n' | mokutil --import /salida/atacante.der
  touch /tmp/reiniciar
fi
