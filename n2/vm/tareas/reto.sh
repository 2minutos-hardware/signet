# Tarea de la llave L: comprueba la EK de B (que llega por la carpeta
# compartida) y le pone un reto, firmado con S; y resuelve el reto que le ha
# puesto B, para que B la compruebe a ella.
cd /salida/emparejar && signet-arranque reto /salida/emparejar/B /salida/emparejar/reto.bin
signet-arranque atestar /salida/dispositivo /salida/emparejar/reto_de_b.bin \
  /salida/emparejar/atest_llave_b.bin
