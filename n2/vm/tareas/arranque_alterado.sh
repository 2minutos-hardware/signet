# Tarea de la VM: lo que ha pasado en la fase de arranque (arriba) y si suena.
export TPM2TOOLS_TCTI=device:/dev/tpmrm0 PYTHONPATH=/app
D=/salida/dispositivo
echo "  Secure Boot: $(mokutil --sb-state 2>&1 | head -1)"
echo "  PCR 11 (UKI medida por systemd-stub + fases): $(tpm2_pcrread sha256:11 | awk '/ 11:/{print $2}')"
grep -q "^signet " /proc/modules || { echo "  (sin signet.ko no hay nada que reproducir)"; exit 0; }
python3 -m signet n2-estado
echo "  Aprobaciones locales del dispositivo: $(ls $D/locales 2>/dev/null | tr '\n' ' ')"
python3 -m signet n2-reproducir /salida/cancion.signet --dispositivo $D --confianza /salida/firma.pub | tail -1
