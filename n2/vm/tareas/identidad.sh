# Tarea de B o R (recién aprovisionado): da su identidad, la EK de su TPM con
# su cadena, para que la llave le pueda poner un reto; y le pone él un reto a
# la llave, para comprobarla antes de atestiguar para ella.
signet-arranque identidad /salida/dispositivo
cd /salida && signet-arranque reto /salida/llave /salida/reto_para_llave.bin
