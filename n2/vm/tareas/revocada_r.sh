# Tarea de la llave robada de Luis (R): en cuanto su módulo ve la lista de
# revocaciones (por ejemplo, porque el ladrón compra algo nuevo), deja de
# hacer operaciones de propiedad: no atestigua para recibir nada.
export PYTHONPATH=/app
cd /salida && SIGNET_LISTA=/salida/lista.sgl \
  signet-arranque atestar /salida/dispositivo /salida/reto.bin /salida/atestacion2.bin
