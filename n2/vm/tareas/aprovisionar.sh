# Tarea de la VM: el initramfs ha aprovisionado el dispositivo (S nace y vive
# en el kernel) porque existía /salida/aprovisionar. Aquí solo se comprueba.
export PYTHONPATH=/app
python3 -m signet n2-estado
echo "== Lo sellado ya no depende del kernel ni del initramfs: solo de"
echo "   la firma de la autoridad sobre el PCR 11 y de los PCR 7 y 14:"
tpm2_pcrread sha256:7,11,14
