# Tarea de la llave L: comprueba la atestación de B y le copia la licencia. Y
# un reto falsificado (con el nonce cambiado) no le vale.
export PYTHONPATH=/app
E=/salida/emparejar
python3 -c "
from signet import formato
c, t, _, _ = formato.leer('/salida/cancion.signet')
open('/tmp/licencia', 'wb').write(formato.unb64(c['licencia']['clave_envuelta']))
open('/tmp/reglas', 'wb').write(formato.reglas_binarias(c, len(t)))"
echo "  ATAQUE: un reto que no ha puesto esta llave (root le cambia el nonce):"
python3 -c "
b = bytearray(open('$E/reto.bin', 'rb').read()); b[0] ^= 1
open('/tmp/reto_falso', 'wb').write(b)"
signet-arranque copiar /salida/dispositivo $E/B /tmp/reto_falso $E/atestacion.bin 1 \
  /salida/aprobaciones /tmp/licencia /tmp/reglas /tmp/robada | sed 's/^/  /'
echo "  ATAQUE: con el reto de verdad, pero sin el PIN de Ana:"
signet-arranque copiar /salida/dispositivo $E/B $E/reto.bin $E/atestacion.bin 1 \
  /salida/aprobaciones /tmp/licencia /tmp/reglas /tmp/robada | sed 's/^/  /'
echo "  Con el reto de verdad y el PIN:"
cd $E && SIGNET_PIN=2468 signet-arranque copiar /salida/dispositivo $E/B $E/reto.bin $E/atestacion.bin 1 \
  /salida/aprobaciones /tmp/licencia /tmp/reglas $E/licencia_b.bin
