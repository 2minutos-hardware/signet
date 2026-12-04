# Tarea de la llave robada de Luis (R). Sin cargar la lista de revocaciones,
# el ladrón resuelve un reto de la llave de Ana para venderle algo. Pero en
# cuanto su módulo ve la lista (por ejemplo, porque compra algo nuevo), deja de
# hacer operaciones de propiedad: no atestigua para recibir nada.
export PYTHONPATH=/app
cd /salida && signet-arranque atestar /salida/dispositivo /salida/reto.bin /salida/atest_emisor.bin
echo "  Con la lista:"
SIGNET_LISTA=/salida/lista.sgl \
  signet-arranque atestar /salida/dispositivo /salida/reto.bin /salida/atestacion2.bin
