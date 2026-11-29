# Tarea de la VM ARM: reproducción N1 y ataques desde el mundo normal.
# Aquí root manda en Linux (sin Secure Boot ni lockdown) y aun así no debe
# poder sacar nada: N1 no confía en el sistema operativo.
UUID=5e110000-5e11-4a00-8000-000000000001
titulo() { echo; echo "━━━ $* ━━━"; }

titulo "Reproducir el estreno (exige N1) a través de la TA"
signet-n1 reproducir /salida/cancion

titulo "ATAQUE: mandar una trama modificada a la TA"
signet-n1 trama-modificada /salida/cancion

titulo "ATAQUE: rebajar el nivel mínimo en las reglas (N1 -> N3)"
signet-n1 reglas-falsas /salida/cancion

titulo "ATAQUE: buscar la clave en el almacenamiento seguro"
echo "  Los archivos existen en el mundo normal, pero van cifrados con la clave del chip:"
for f in /salida/tee/*; do echo "    $f: $(head -c 24 "$f" | od -An -tx1 | tr -d '\n')…"; done

titulo "ATAQUE: cambiar la TA por una modificada (firmada por el atacante)"
cp /salida/ta_atacante.ta /tmp/ta/$UUID.ta
mkdir -p /tmp/x
signet-n1 publica /tmp/x

titulo "ATAQUE: root lee la memoria segura (donde corre OP-TEE) y la UART del DAC"
for dir in 0x0e100000 0x09040000; do
  ( devmem $dir 32 >/tmp/devmem 2>&1 && echo "  ‼ $dir legible: $(cat /tmp/devmem)" ) \
    || echo "  ✓ $dir: $(cat /tmp/devmem 2>/dev/null | head -1)"
done
