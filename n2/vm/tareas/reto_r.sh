# Tarea de la llave de Ana: comprueba la EK de la llave de Luis (R) y le pone
# un reto, como para emparejar; y resuelve el reto que le ha puesto R.
cd /salida/emparejar && signet-arranque reto /salida/emparejar/R /salida/emparejar/reto_r.bin
signet-arranque atestar /salida/dispositivo /salida/emparejar/reto_de_r.bin \
  /salida/emparejar/atest_llave_r.bin
