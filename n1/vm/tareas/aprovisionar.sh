# Tarea de la VM ARM: la TA crea la clave del dispositivo dentro del TEE.
mkdir -p /salida/dispositivo
signet-n1 aprovisionar /salida/dispositivo
echo "  Lo que el mundo normal ve del almacenamiento seguro (cifrado por OP-TEE):"
ls -la /salida/tee | sed 's/^/    /'
