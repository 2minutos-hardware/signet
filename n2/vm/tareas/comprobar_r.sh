# Tarea de la llave de Ana: la llave robada de Luis quiere venderle algo. Antes
# de atestiguar para recibir, la llave de Ana la comprueba: está revocada.
E=/salida/emparejar
cd $E && SIGNET_LISTA=/salida/dispositivo/lista.sgl signet-arranque atestar-para \
  /salida/dispositivo $E/reto_de_r.bin /tmp/atestacion $E/R $E/reto_r.bin $E/atest_r_emisor.bin 1 \
  /salida/aprobaciones
