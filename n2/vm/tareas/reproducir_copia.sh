# Tarea de B, ya emparejado: reproduce la compra de la llave con su copia.
export PYTHONPATH=/app
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo /salida/dispositivo \
  --confianza /salida/firma.pub --licencia /salida/licencia_b.bin
