# Tarea de la VM: el dueño ya tenía una MOK suya registrada (como en Fedora
# para NVIDIA o VirtualBox) cuando se instala Signet. Con su clave podría
# firmar un módulo que lea S, así que el módulo no aprovisiona (arriba, el
# motivo). Se comprueba que no hay dispositivo.
echo "  MOK registradas:"
mokutil --list-enrolled 2>/dev/null | grep -a "Subject:" | sed 's/^ */    /'
if [ -f /salida/dispositivo/o.pub ]; then
  echo "  ‼ se ha aprovisionado con una MOK del dueño registrada"
else
  echo "  ✓ sin dispositivo: el módulo no ha aprovisionado con esa MOK"
fi
