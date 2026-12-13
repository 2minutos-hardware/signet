#!/usr/bin/env python3
"""Prueba la marca de agua (versión 2).

1. La del módulo y la TA (n2/modulo/signet_marca.c, compilada aquí con ASan
   y UBSan) da lo mismo que la de referencia (signet/marca.py), a ±1 LSB, en
   mono, estéreo y 3 canales, y no pierde el final de la canción.
2. Los chips coinciden con el vector de prueba de la SPEC (con W = 00 01 … 1f).
3. La detección encuentra la marca de la salida del C tras una grabación
   analógica simulada, un recorte, un cambio de velocidad y ruido, y no la
   encuentra con IDs ajenos.

Las pruebas con música real y códecs (MP3, AAC, Opus…) están en
marca/banco.py: necesitan descargar la música y ffmpeg.

    python3 n2/pruebas/prueba_marca.py
"""
import os
import subprocess
import sys

import numpy as np

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(AQUI)))
from signet import audio, marca  # noqa: E402

W = bytes(range(32))           # clave de marca de prueba
WX = W.hex()
FR = 44100
VECTOR = "0111000000000101"   # SPEC §15
fallos = 0


def ok(cond, texto):
    global fallos
    print(f"  {'✓' if cond else '‼'} {texto}")
    fallos += not cond


def marca_c(x16, w=W):
    canales = x16.shape[1]
    r = subprocess.run([os.path.join(AQUI, "prueba_marca"), w.hex(), str(canales)],
                       input=x16.astype("<i2").tobytes(), capture_output=True)
    if r.returncode or r.stderr:
        print(r.stderr.decode()[:2000])
        raise SystemExit("prueba_marca ha fallado")
    y = np.frombuffer(r.stdout, "<i2").reshape(-1, canales).astype(np.int64)
    return y[marca.N:]                      # sin el retardo


def main():
    subprocess.run(["make", "-s", "-C", AQUI, "prueba_marca"], check=True)
    demo = audio.cancion_demo(12.0)
    x16 = np.round(demo * 32767).astype(np.int64)

    # 1. C frente a Python
    for canales in (2, 1, 3):
        x = x16[:, :1] if canales == 1 else x16 if canales == 2 else \
            np.stack([x16[:, 0], x16[:, 1], x16[::-1, 0]], 1)
        y_c = marca_c(x)
        y_py = np.round(marca.incrustar(x / 32768.0, W) * 32768).astype(np.int64)
        d = np.abs(y_c - y_py)
        ok(len(y_c) == len(x) and d.max() <= 1,
           f"{canales} canal(es): el C da lo mismo que Python (dif. máx. {d.max()} LSB, "
           f"{len(y_c)} de {len(x)} muestras)")

    # 2. Vector de prueba de los chips (SPEC §15)
    c = marca.chips(W, 1)[0]
    bits = "".join("1" if v > 0 else "0" for v in c[:16])
    ok(bits == VECTOR, f"chips de la trama 0 con W = 00 01 … 1f: {bits}")

    # 3. Detección sobre la salida del C
    y = marca_c(x16) / 32768.0
    grab = marca.simular_grabacion(y, FR)
    t = np.arange(int(len(y) / 1.01))
    rapida = np.stack([np.interp(t * 1.01, np.arange(len(y)), y[:, k]) for k in range(2)], 1)
    ruido = y + np.random.default_rng(1).normal(0, np.sqrt(np.mean(y ** 2) / 100), y.shape)
    casos = [("grabación analógica simulada", grab), ("sin los 4 primeros segundos", y[4 * FR:]),
             ("velocidad +1 %", rapida), ("ruido a 20 dB", ruido)]
    for nombre, g in casos:
        z = marca.puntuacion(g, W)[0]
        ok(z > marca.UMBRAL, f"{nombre}: z = {z:.1f} (umbral {marca.UMBRAL:.0f})")
    ajenos = [marca.puntuacion(grab, bytes([i]) * 32)[0] for i in (1, 2, 3)]
    ok(max(ajenos) < marca.UMBRAL, f"con claves ajenas: z máx. = {max(ajenos):.1f}")
    ok(marca.puntuacion(demo, W)[0] < marca.UMBRAL, "la canción original no tiene la marca")
    sys.exit(1 if fallos else 0)


if __name__ == "__main__":
    main()
