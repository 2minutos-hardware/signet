# Tarea de la llave de Ana: pone el PIN de su llave (a partir de aquí, sin él
# no empareja, ni presta, ni vende) y da su identidad, la EK de su TPM: los
# dispositivos que reciban algo de ella la comprobarán antes.
signet-arranque pin 2468
signet-arranque identidad /salida/dispositivo
