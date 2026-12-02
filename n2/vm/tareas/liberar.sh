# Tarea de B: devuelve su copia. Root se ha guardado el archivo, pero B ya no
# la abre: la serie está en su lista de liberadas, en el TPM.
export PYTHONPATH=/app
cp /salida/licencia_b.bin /tmp/guardada
cd /salida && signet-arranque liberar /salida/dispositivo /salida/licencia_b.bin /salida/recibo.bin
echo "  ATAQUE: reproducir con la copia guardada antes de liberarla:"
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo /salida/dispositivo \
  --confianza /salida/firma.pub --licencia /tmp/guardada | tail -1
