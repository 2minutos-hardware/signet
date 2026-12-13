#!/usr/bin/env python3
"""Muestras para escuchar la marca de agua actual (signet/marca.py).

    python3 marca/escuchar.py                      # la fuerza actual (±1 dB)
    python3 marca/escuchar.py --alfa 0.5           # solo una prueba a ciegas más suave

Deja en marca/escuchar/ (ignorada por git), para cada canción, 20 s:
  - NOMBRE_original.wav y NOMBRE_con_marca.wav, para comparar sabiendo cuál es;
  - prueba_ciega/NOMBRE_A.wav y NOMBRE_B.wav: una de las dos lleva la marca,
    al azar. Escribe cuál crees que es y luego mira prueba_ciega/soluciones.txt.
Si aciertas mucho más de la mitad, la marca se oye.
"""
import argparse
import os
import secrets
import shutil
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(AQUI))
from signet import audio, marca  # noqa: E402

FR = 44100


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--alfa", type=float, default=marca.ALFA,
                   help="fuerza en dB (si no es la actual, solo hace la prueba a ciegas)")
    a = p.parse_args()
    actual = a.alfa == marca.ALFA
    salida = os.path.join(AQUI, "escuchar")
    ciega = os.path.join(salida, "prueba_ciega" + ("" if actual else f"_{a.alfa:g}dB".replace(".", ",")))
    shutil.rmtree(ciega, ignore_errors=True)
    os.makedirs(ciega)
    w = secrets.token_bytes(32)
    soluciones = []
    for f in sorted(os.listdir(os.path.join(AQUI, "musica"))):
        if not f.endswith(".wav"):
            continue
        nombre = f[:-4]
        x, _ = audio.leer_wav(os.path.join(AQUI, "musica", f))
        x = x[30 * FR:50 * FR]
        y = marca.incrustar(x, w, a.alfa)
        if actual:
            audio.escribir_wav(os.path.join(salida, f"{nombre}_original.wav"), x, FR)
            audio.escribir_wav(os.path.join(salida, f"{nombre}_con_marca.wav"), y, FR)
        marcada = secrets.choice("AB")
        for letra in "AB":
            audio.escribir_wav(os.path.join(ciega, f"{nombre}_{letra}.wav"),
                               y if letra == marcada else x, FR)
        soluciones.append(f"{nombre}: la marca está en {marcada}")
        print(nombre, "listo")
    with open(os.path.join(ciega, "soluciones.txt"), "w") as s:
        s.write("\n".join(soluciones) + "\n")


if __name__ == "__main__":
    main()
