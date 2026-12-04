#!/usr/bin/env python3
"""Descarga la música de prueba de la marca de agua desde Wikimedia Commons.

Grabaciones con licencia libre (dominio público, CC BY, CC BY-SA), de
géneros distintos. No se guardan en el repositorio: se descargan aquí, a
marca/musica/ (ignorada por git), se comprueban por su SHA-1 y se
convierten a WAV de 44,1 kHz y 16 bits con ffmpeg.

    python3 marca/descargar_musica.py
"""
import hashlib
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
DESTINO = os.path.join(AQUI, "musica")

# (nombre corto, archivo en Commons, SHA-1, licencia, autor)
MUSICA = [
    ("rock", "4th Street Exit - Systems Go - United States Air Force Band of Flight.mp3",
     "a695b93a6fcd99c4e48a8686724c6ecfa1ec94ea", "dominio público",
     "Steve Ward; U.S. Air Force Band of Flight"),
    ("orquesta", "The Stars and Stripes Forever (2017) - Symphony Orchestra - United States Air Force Band.mp3",
     "fea3c311120ab4d4666de3e72daf9832dfa1e5ac", "dominio público",
     "John Philip Sousa; U.S. Air Force Band"),
    ("piano", "Beethoven - Piano Sonata No. 28 in A Major, Op. 101 - II. Lebhaft. Marschmäßig.ogg",
     "df976b6e4d34e90841ac1fcaceab04d691671859", "dominio público", "Ludwig van Beethoven"),
    ("pop", "Caleb Baker - Crush Song.ogg",
     "b75bfe79dbe241be5f5df6c36d59536509060ab8", "CC BY-SA 3.0", "Caleb Baker"),
    ("jazz", "It's a jazz thing.ogg",
     "97014f48b8812003aee48b7ce7046f075e6e5bec", "CC BY 3.0", "smiling cynic"),
    ("hiphop", "Raspberrymusic - Lofi Hip Hop Upbeat.ogg",
     "8f140509c3343e5a68351657ea70ad432ad37427", "CC BY 4.0", "raspberrymusic"),
    ("electronica", "07-automatization.opus",
     "5f8fe8576c11ca6aa396950c269ca1d0c6695cdf", "CC BY-SA 4.0", "Complex Numbers"),
]


def _bajar(url, intentos=6):
    """Con pausas: Commons limita las descargas seguidas (HTTP 429)."""
    pet = urllib.request.Request(url, headers={"User-Agent": "signet-pruebas-marca/0.1"})
    for i in range(intentos):
        time.sleep(3)
        try:
            with urllib.request.urlopen(pet, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code != 429 or i == intentos - 1:
                raise
            espera = int(e.headers.get("Retry-After") or 0) or 15 * (i + 1)
            print(f"  (Commons pide esperar {espera} s)")
            time.sleep(espera)


def main():
    os.makedirs(DESTINO, exist_ok=True)
    for nombre, archivo, sha1, licencia, autor in MUSICA:
        wav = os.path.join(DESTINO, nombre + ".wav")
        if os.path.exists(wav):
            continue
        carpeta = os.path.join(DESTINO, "descargas", nombre)   # una por archivo
        os.makedirs(carpeta, exist_ok=True)
        orig = os.path.join(carpeta, "original" + os.path.splitext(archivo)[1])
        url = ("https://commons.wikimedia.org/wiki/Special:FilePath/"
               + urllib.parse.quote(archivo.replace(" ", "_")))
        datos = _bajar(url)
        if hashlib.sha1(datos).hexdigest() != sha1:
            sys.exit(f"{nombre}: el SHA-1 no coincide; no se usa")
        with open(orig, "wb") as f:
            f.write(datos)
        subprocess.run(["ffmpeg", "-loglevel", "fatal", "-y", "-i", orig, "-ac", "2",
                        "-ar", "44100", "-sample_fmt", "s16", "-map_metadata", "-1", wav],
                       check=True)
        print(f"  {nombre:<12} {len(datos) / 1e6:4.1f} MB  {licencia:<16} {autor}")
    print(f"Música en {DESTINO}")


if __name__ == "__main__":
    main()
