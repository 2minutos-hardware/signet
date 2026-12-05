#!/usr/bin/env python3
"""Genera signet_sbc_tablas.h: las tablas del codificador SBC (signet_sbc.c).

- El filtro prototipo de análisis de 8 subbandas de la especificación A2DP
  (apéndice B, «Proto_8_80»), en Q31. Los valores son los de la
  especificación; transcritos de cosdata.c de bta2dpd (NetBSD, licencia BSD,
  Nathanial Sloss), que los da en orden natural.
- La matriz del análisis, M[k][i] = cos((k + 0.5)(i - 4) pi / 8), en Q24.
- Los desplazamientos de la asignación por sonoridad (A2DP, apéndice B).

    python3 generar_sbc.py > signet_sbc_tablas.h
"""
import math

PROTO_8_80 = [
    0.00000000e+00, 1.56575398e-04, 3.43256425e-04, 5.54620202e-04,
    8.23919506e-04, 1.13992507e-03, 1.47640169e-03, 1.78371725e-03,
    2.01182542e-03, 2.10371989e-03, 1.99454554e-03, 1.61656283e-03,
    9.02154502e-04, -1.78805361e-04, -1.64973098e-03, -3.49717454e-03,
    5.65949473e-03, 8.02941163e-03, 1.04584443e-02, 1.27472335e-02,
    1.46525263e-02, 1.59045603e-02, 1.62208471e-02, 1.53184106e-02,
    1.29371806e-02, 8.85757540e-03, 2.92408442e-03, -4.91578024e-03,
    -1.46404076e-02, -2.61098752e-02, -3.90751381e-02, -5.31873032e-02,
    6.79989431e-02, 8.29847578e-02, 9.75753918e-02, 1.11196689e-01,
    1.23264548e-01, 1.33264415e-01, 1.40753505e-01, 1.45389847e-01,
    1.46955068e-01, 1.45389847e-01, 1.40753505e-01, 1.33264415e-01,
    1.23264548e-01, 1.11196689e-01, 9.75753918e-02, 8.29847578e-02,
    -6.79989431e-02, -5.31873032e-02, -3.90751381e-02, -2.61098752e-02,
    -1.46404076e-02, -4.91578024e-03, 2.92408442e-03, 8.85757540e-03,
    1.29371806e-02, 1.53184106e-02, 1.62208471e-02, 1.59045603e-02,
    1.46525263e-02, 1.27472335e-02, 1.04584443e-02, 8.02941163e-03,
    -5.65949473e-03, -3.49717454e-03, -1.64973098e-03, -1.78805361e-04,
    9.02154502e-04, 1.61656283e-03, 1.99454554e-03, 2.10371989e-03,
    2.01182542e-03, 1.78371725e-03, 1.47640169e-03, 1.13992507e-03,
    8.23919506e-04, 5.54620202e-04, 3.43256425e-04, 1.56575398e-04,
]
OFFSET8 = [[-2, 0, 0, 0, 0, 0, 0, 1], [-3, 0, 0, 0, 0, 0, 1, 2],
           [-4, 0, 0, 0, 0, 0, 1, 2], [-4, 0, 0, 0, 0, 0, 1, 2]]


def filas(vals, ancho=6):
    return "\n".join("\t" + " ".join(f"{v}," for v in vals[i:i + ancho])
                     for i in range(0, len(vals), ancho))


print("/* SPDX-License-Identifier: GPL-2.0 */")
print("/* Generado por generar_sbc.py: no editar a mano. */")
print("#ifndef SIGNET_SBC_TABLAS_H\n#define SIGNET_SBC_TABLAS_H\n")
print("/* Prototipo de análisis de 8 subbandas (A2DP, apéndice B), Q31 */")
print("static const s32 sl_sbc_proto8[80] = {")
print(filas([round(c * 2 ** 31) for c in PROTO_8_80]))
print("};\n")
print("/* M[k][i] = cos((k + 0.5)(i - 4) pi / 8), Q24 */")
print("static const s32 sl_sbc_cos8[8][16] = {")
for k in range(8):
    print("\t{ " + ", ".join(str(round(math.cos((k + 0.5) * (i - 4) * math.pi / 8) * 2 ** 24))
                             for i in range(16)) + " },")
print("};\n")
print("/* Asignación por sonoridad: por frecuencia (16, 32, 44,1, 48 kHz) y subbanda */")
print("static const s8 sl_sbc_offset8[4][8] = {")
for f in OFFSET8:
    print("\t{ " + ", ".join(map(str, f)) + " },")
print("};\n\n#endif")
