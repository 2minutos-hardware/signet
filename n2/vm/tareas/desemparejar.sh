# Tarea de la llave L: desempareja a B con su recibo. Uno falsificado (otra
# serie) no vale.
E=/salida/emparejar
python3 -c "
b = bytearray(open('$E/recibo.bin', 'rb').read()); b[21] ^= 1
open('/tmp/recibo_falso', 'wb').write(b)"
echo "  ATAQUE: un recibo falsificado:"
signet-arranque desemparejar $E/B /tmp/recibo_falso | sed 's/^/  /'
echo "  Con el recibo de B:"
signet-arranque desemparejar $E/B $E/recibo.bin
