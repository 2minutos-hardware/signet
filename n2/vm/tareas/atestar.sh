# Tarea de B (o R): sin emparejar no puede abrir la canción de la llave. Para
# recibir, comprueba antes a la llave (su atestación para el reto de B, y que
# no está revocada) y solo entonces resuelve el reto de la llave y atestigua
# sus claves, para ella.
export PYTHONPATH=/app
echo "  ATAQUE: intentar abrir la compra de la llave sin emparejarse:"
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo /salida/dispositivo \
  --confianza /salida/firma.pub | tail -1
cd /salida && signet-arranque atestar-para /salida/dispositivo /salida/reto.bin /salida/atestacion.bin \
  /salida/llave /salida/reto_para_llave.bin /salida/atest_llave.bin 1 /salida/aprobaciones
