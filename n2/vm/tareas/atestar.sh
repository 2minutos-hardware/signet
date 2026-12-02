# Tarea de B: sin emparejar no puede abrir la canción de la llave; resuelve el
# reto y atestigua sus claves.
export PYTHONPATH=/app
echo "  ATAQUE: B intenta abrir la compra de la llave sin emparejarse:"
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo /salida/dispositivo \
  --confianza /salida/firma.pub | tail -1
cd /salida && signet-arranque atestar /salida/dispositivo /salida/reto.bin /salida/atestacion.bin
