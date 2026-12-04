#!/usr/bin/env python3
"""Genera signet_seno.h: la tabla de senos (Q30) y las ganancias de la marca.

El kernel no usa coma flotante, así que la ventana, los giros de la FFT y las
ganancias de la marca (signet_marca.c) salen de aquí. El archivo generado está
en el repositorio; esto solo hace falta si cambian N o ALFA.

    python3 generar_seno.py > signet_seno.h
"""
import math

N = 2048
ALFA = 1.0       # dB, como ALFA en signet/marca.py
Q = 1 << 30

print("/* SPDX-License-Identifier: GPL-2.0 */")
print("/* Generado por generar_seno.py: no editar a mano. */")
print("#ifndef SIGNET_SENO_H\n#define SIGNET_SENO_H\n")
print(f"/* sen(pi m / {N}) en Q30, para m = 0 .. {N // 2} */")
print(f"static const s32 sl_seno[{N // 2 + 1}] = {{")
vals = [round(math.sin(math.pi * m / N) * Q) for m in range(N // 2 + 1)]
for i in range(0, len(vals), 6):
    print("\t" + " ".join(f"{v}," for v in vals[i:i + 6]))
print("};\n")
print(f"/* 10^(+-{ALFA}/20) - 1 en Q30: lo que se suma a un bin de una casilla */")
print(f"#define SL_MARCA_SUBE\t{round((10 ** (ALFA / 20) - 1) * Q)}")
print(f"#define SL_MARCA_BAJA\t({round((10 ** (-ALFA / 20) - 1) * Q)})")
print("\n#endif")
