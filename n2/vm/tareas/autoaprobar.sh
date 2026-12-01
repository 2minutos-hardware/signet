# Tarea de la VM: con S cargado (UKI v2), el módulo aprueba él mismo la UKI v3,
# que viene firmada por la fundación y sin aprobación de la autoridad. No
# aprueba ni una firmada por otra clave ni una con un byte cambiado.
D=/salida/dispositivo
echo "  Aprobar la UKI v3 (firma de la fundación, versión en .signet):"
signet-arranque aprobar-uki $D /salida/uki_v3.efi | sed 's/^/  /'
echo "  ATAQUE: la misma UKI firmada por la clave del atacante:"
signet-arranque aprobar-uki $D /salida/uki_atacante.efi | sed 's/^/  /'
echo "  ATAQUE: la UKI v3 con la línea de órdenes cambiada (la firma ya no cuadra):"
signet-arranque aprobar-uki $D /salida/uki_modificada.efi | sed 's/^/  /'
echo "  Aprobaciones locales: $(ls $D/locales | tr '\n' ' ')"
