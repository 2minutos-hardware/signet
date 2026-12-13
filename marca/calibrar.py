#!/usr/bin/env python3
"""Calibra la detección por ventanas de la marca (signet/marca.py).

Con música real marcada (y la misma con cambios de velocidad a trozos), mide
la puntuación por ventanas de muchas claves AJENAS: su media y su desviación
son las que ponen esa búsqueda en la misma escala que la global (y así vale
el mismo umbral). Pensado para GitHub Actions (calibrar-marca.yml), porque
usa bastante CPU.

    python3 marca/calibrar.py [--claves 192] [--procesos 4] [--segundos 30]

Da la media y la desviación POR VENTANA (suma/nv y desviación/raíz(nv)):
tienen que salir parecidas con grabaciones de distinta duración.
"""
import argparse
import json
import os
import sys

import numpy as np

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(AQUI))
sys.path.insert(0, AQUI)
from signet import audio, marca  # noqa: E402

G = {}


def grabaciones(segundos):
    import banco
    out = []
    for nombre in ("rock", "piano", "hiphop", "jazz"):
        x, _ = audio.leer_wav(os.path.join(AQUI, "musica", nombre + ".wav"))
        x = x[30 * 44100:(30 + segundos) * 44100]
        y = marca.incrustar(x, "verdadera")
        rng = np.random.default_rng(9)
        tramos = 1 + rng.uniform(-0.05, 0.05, segundos)
        out.append((nombre, y))
        out.append((nombre + " a trozos", banco._deformar(lambda t: tramos[(t / 1.5).astype(int)])(y)))
    return out


def iniciar(grabs):
    G["datos"] = []
    for _, x in grabs:
        P = marca._espectro(x, marca.H // 4).astype(np.float32)
        G["datos"].append((P, (len(x) + 60 * 44100) // marca.H + 2, {}))


def puntuar(a):
    i, idx = a
    P, K, cache = G["datos"][idx]
    C = marca.chips(f"ajena{i}" if i >= 0 else "verdadera", K)
    Cb = C - 0.5 * (np.roll(C, 1, 0) + np.roll(C, -1, 0))
    n = 1 << int(np.ceil(np.log2(len(P) / 4 * 1.07 + K + 2)))
    FC = np.fft.rfft(Cb, n, axis=0)

    def L_de(s):
        k = round(s, 6)
        if k not in cache:
            cache[k] = marca._casillas(P, s).astype(np.float32)
        return cache[k]
    S, nv, _ = marca._por_ventanas(P, L_de, 4, FC, n, K)
    return S, nv


def main():
    from multiprocessing import Pool
    p = argparse.ArgumentParser()
    p.add_argument("--claves", type=int, default=192)
    p.add_argument("--procesos", type=int, default=4)
    p.add_argument("--segundos", type=int, default=30)
    a = p.parse_args()
    grabs = grabaciones(a.segundos)
    with Pool(a.procesos, initializer=iniciar, initargs=(grabs,)) as pool:
        r = pool.map(puntuar, [(i, i % len(grabs)) for i in range(a.claves)])
        buenas = pool.map(puntuar, [(-1, j) for j in range(len(grabs))])
    nv = r[0][1]
    S = np.array([s for s, _ in r])
    media, desv = S.mean() / nv, S.std() / np.sqrt(nv)

    def z(s):   # en la escala de la búsqueda global, con esta calibración
        return 5.8 + 0.24 * (s - nv * media) / (np.sqrt(nv) * desv)
    zc = 5.8 + 0.24 * (S - nv * marca._VENT_MEDIA) / (np.sqrt(nv) * marca._VENT_DESV)
    res = {"segundos": a.segundos, "ventanas": nv, "claves": int(len(S)),
           "media_por_ventana": float(media), "desv_por_ventana": float(desv),
           "z_max_ajenas_con_la_calibracion_actual": float(zc.max()),
           "con_la_clave": {grabs[j][0]: round(float(z(b[0])), 2) for j, b in enumerate(buenas)}}
    print(json.dumps(res, indent=1, ensure_ascii=False))
    with open("calibracion.json", "w") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
