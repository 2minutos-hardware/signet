# Tarea de la llave de Ana: la tienda ha revocado la llave robada de Luis (R)
# y vende a Ana una canción nueva, con la lista de revocaciones n.º 1.
export PYTHONPATH=/app
E=/salida/emparejar
echo "  ATAQUE: abrir la canción nueva sin darle al módulo la lista que trae:"
cd /app && python3 - <<'PY'
from signet import formato, n2
cab, tramas, _, _ = formato.leer("/salida/cancion3.signet")
d = "/salida/dispositivo"
m = n2.Modulo()
try:
    m.abrir(open(d + "/d.pub", "rb").read(), open(d + "/d.priv", "rb").read(),
            formato.unb64(cab["licencia"]["clave_envuelta"]),
            formato.reglas_binarias(cab, len(tramas)))
    print("  ‼ abierta sin la lista")
except n2.ErrorModulo as e:
    print("  ✓ rechazado:", e)
PY
echo
echo "  Con la lista (el reproductor la carga sola, porque viene en el archivo):"
python3 -m signet n2-reproducir /salida/cancion3.signet --dispositivo /salida/dispositivo \
  --confianza /salida/firma.pub | grep -v "firma de la discográfica"
echo
echo "  ATAQUE: Ana intenta vender la canción nueva a la llave robada de Luis:"
python3 -c "
from signet import formato
c, t, _, _ = formato.leer('/salida/cancion3.signet')
open('/tmp/licencia', 'wb').write(formato.unb64(c['licencia']['clave_envuelta']))
open('/tmp/reglas', 'wb').write(formato.reglas_binarias(c, len(t)))"
cd $E && SIGNET_PIN=2468 signet-arranque transferir /salida/dispositivo $E/R $E/reto_r.bin \
  $E/atestacion_r.bin 1 /salida/aprobaciones /tmp/licencia /tmp/reglas venta 0 /tmp/para_r.bin
