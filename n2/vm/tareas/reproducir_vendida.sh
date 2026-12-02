# Tarea de la llave de Luis (R): reproduce la canción que ha comprado de
# segunda mano, con su licencia.
export PYTHONPATH=/app
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo /salida/dispositivo \
  --confianza /salida/firma.pub --licencia /salida/licencia_r.bin
