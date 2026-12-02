# Tarea de la llave de Ana: vende la canción a la llave de Luis (R), ya
# atestiguada. Después, Ana ya no puede reproducirla.
export PYTHONPATH=/app
E=/salida/emparejar
python3 -c "
from signet import formato
c, t, _, _ = formato.leer('/salida/cancion.signet')
open('/tmp/licencia', 'wb').write(formato.unb64(c['licencia']['clave_envuelta']))
open('/tmp/reglas', 'wb').write(formato.reglas_binarias(c, len(t)))"
cd $E && SIGNET_PIN=2468 signet-arranque transferir /salida/dispositivo $E/R $E/reto_r.bin $E/atestacion_r.bin 1 \
  /salida/aprobaciones /tmp/licencia /tmp/reglas venta 0 $E/licencia_r.bin
echo "  Ana intenta reproducir la canción que ha vendido:"
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo /salida/dispositivo \
  --confianza /salida/firma.pub | tail -1
