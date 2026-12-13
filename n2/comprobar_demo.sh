#!/usr/bin/env bash
# Comprueba el registro de n2/demo_vm.sh: que han salido los resultados clave
# de cada paso y que ningún ataque ha funcionado ("‼"). Para GitHub Actions,
# donde la demo tiene que fallar si algo no sale como debe.
#
#   n2/demo_vm.sh 2>&1 | tee demo.log
#   n2/comprobar_demo.sh demo.log
set -uo pipefail
L="$1"
fallos=0

hay() {   # mínimo  descripción  texto
  local n
  n=$(grep -acF -- "$3" "$L")
  if (( n >= $1 )); then
    echo "  ✓ $2"
  else
    echo "  ✗ $2 (esperaba «$3» al menos $1 veces; hay $n)"
    fallos=$((fallos + 1))
  fi
}
no_hay() {   # descripción  texto
  if grep -aqF -- "$2" "$L"; then
    echo "  ✗ $1:"; grep -aF -- "$2" "$L" | head -5 | sed 's/^/      /'
    fallos=$((fallos + 1))
  else
    echo "  ✓ $1"
  fi
}

echo "Comprobación de la demo N2:"
hay 1 "el módulo recibe los intermedios de la EK desde disco" "intermedios de la EK desde disco"
hay 1 "aprovisiona el dispositivo" "✓ dispositivo aprovisionado"
hay 1 "no aprovisiona con una MOK del dueño ya registrada" "la lista MOK tiene una clave que no es de la fundación"
hay 1 "sin dispositivo tras ese intento" "✓ sin dispositivo: el módulo no ha aprovisionado con esa MOK"
hay 6 "reproduce (pasos 4, 11, 12, 15, 17, B en el 19 y Luis en el 23)" "tramas enviadas cifradas al kernel"
hay 2 "la marca sale en los altavoces y tras la grabación" "MARCA ENCONTRADA"
hay 3 "lo que suena es la canción: FLAC bien decodificado en el kernel (pasos 5, 19 y 23)" "(es la canción, con la marca)"
hay 2 "una trama o su cabecera FLAC en claro modificadas no pasan" "✓ rechazada: la trama 0 no supera la verificación"
hay 1 "se convierte la aprobación de la v2" "aprobación de la versión 2 convertida en local"
hay 1 "se aplica la revocación de la v1" "✓ revocadas las versiones anteriores a la 2"
hay 1 "la v1 revocada no abre S" "esa aprobación está revocada"
hay 1 "la loopback no se acepta como salida" "salida no permitida: la tarjeta"
hay 1 "Bluetooth: btvirt no funciona con lockdown (necesita debugfs)" "btvirt no puede crear sus controladores"
hay 1 "Bluetooth: un lanzamiento que no lo permite no suena por Bluetooth" "este lanzamiento no permite Bluetooth"
hay 1 "systemd sin leave-initrd: no reproduce" "la fase de arranque sigue abierta"
hay 1 "dbx y db: el módulo vuelve a sellar S" "S sellado de nuevo para el PCR 7 que habrá (cambian: db, dbx"
hay 1 "db: la actualización (firmada con la KEK) se aplica" "db actualizado: lleva una CA nueva"
hay 1 "dbx: el O previsto abre S tras reiniciar" "el O previsto pasa a ser O"
hay 2 "shim rechaza la UKI sin firmar y la v1 en dbx" "shim se niega a arrancar la UKI"
hay 1 "autoaprobación de la UKI v3" "UKI v3 aprobada por el propio dispositivo"
hay 1 "la UKI v3 abre S con su aprobación propia" "aprobación de la versión 3; falta cerrar la fase"
hay 1 "UKI del atacante: no se autoaprueba" "uki_atacante.efi: la UKI no está firmada"
hay 1 "UKI modificada: no se autoaprueba" "uki_modificada.efi: la UKI no está firmada"
hay 1 "emparejar: la llave comprueba la EK de B y le pone un reto" "EK del otro dispositivo comprobada; reto puesto"
hay 1 "emparejar: B atestigua sus claves" "atestación de este dispositivo (nivel N2)"
hay 1 "emparejar: un reto falsificado no vale" "ese reto no lo ha puesto esta llave"
hay 1 "emparejar: la llave copia la licencia para B" "licencia copiada para B"
hay 1 "emparejar: lo que suena en B lleva la marca de B" "salió del dispositivo 'Coche de Ana (B)'"
hay 1 "B libera su copia" "copia liberada: este dispositivo ya no la abre"
hay 1 "una copia liberada no se abre ni restaurada" "ya se liberó en este dispositivo"
hay 1 "un recibo falsificado no vale" "el recibo no vale"
hay 1 "la llave desempareja a B con su recibo" "✓ dispositivo desemparejado"
hay 1 "reventa: la llave de Ana vende a la de Luis" "vendida; aquí ya no se abre"
hay 2 "reventa: Ana ya no reproduce lo que ha vendido" "ya se liberó en este dispositivo"
hay 1 "reventa: lo que suena en la llave de Luis lleva su marca" "salió del dispositivo 'Luis (R)'"
hay 1 "marca: sin la clave de marca del dispositivo no suena" "falta la clave de marca de este dispositivo"
hay 1 "Ana pone el PIN de su llave" "PIN del dueño puesto"
hay 1 "revocación: una compra nueva exige la lista que trae" "esta compra exige la lista de revocaciones n.º 1"
hay 1 "revocación: el módulo acepta la lista de la tienda" "lista de revocaciones n.º 1 aceptada"
hay 2 "revocación: la llave no vende a una revocada ni recibe de ella" "el otro dispositivo está revocado"
hay 2 "atestación en los dos sentidos: B y R comprueban a la llave antes de recibir" "es un dispositivo Signet (nivel N2) y no está revocado"
hay 2 "atestación en los dos sentidos: B y R atestiguan solo para ella" "solo para el dispositivo comprobado"
hay 1 "revocación: la llave revocada deja de operar" "este dispositivo está revocado"
hay 1 "sin el PIN, la llave no empareja" "hace falta el PIN del dueño"
no_hay "ningún ataque ha funcionado" "‼"
no_hay "nadie ha robado la clave" "CLAVE ROBADA"

if (( fallos )); then
  echo "Fallos: $fallos"
  exit 1
fi
echo "Todo como debe."
