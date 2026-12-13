#!/usr/bin/env bash
# Fuzzing del código de signet.ko que analiza entrada no fiable, con libFuzzer
# (ASan y UBSan): tramas FLAC, la UKI que se autoaprueba, los registros que
# llegan por ioctl, el registro de eventos del firmware y las respuestas del
# TPM. Falla si alguno encuentra un fallo; lo que lo provoca queda en
# fallos/ para reproducirlo (./fuzz_X fallos/X_crash-…).
#
#   n2/pruebas/fuzz/ejecutar.sh [SEGUNDOS_POR_ARNÉS]   (60 por defecto)
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
T="${1:-60}"
cd "$AQUI"
make -s
rm -rf semillas fallos; mkdir -p fallos
python3 semillas.py semillas
mal=0
for k in flac uki registros tpm; do
  if ./fuzz_$k -max_total_time="$T" -max_len=20000 -artifact_prefix="fallos/${k}_" \
       "semillas/$k" > "fallos/$k.log" 2>&1; then
    echo "  ✓ $k: $(grep -a -o 'Done [0-9]* runs' "fallos/$k.log" | tail -1) sin fallos" \
         "($(grep -a -o 'cov: [0-9]*' "fallos/$k.log" | tail -1))"
  else
    echo "  ‼ $k: fallo encontrado"
    grep -a -E "ERROR|SUMMARY|#[0-9] .* in " "fallos/$k.log" | head -12 | sed 's/^/      /'
    mal=1
  fi
done
exit $mal
