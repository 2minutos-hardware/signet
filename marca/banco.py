#!/usr/bin/env python3
"""Banco de pruebas de la marca de agua con música real.

A un fragmento de cada canción de marca/musica/ (descargar_musica.py) se le
pone la marca de un dispositivo y después se le hace lo que haría quien filtra
una grabación: grabarla en analógico, comprimirla (MP3, AAC, Opus, Vorbis),
remuestrearla, cambiarle la velocidad o el tempo, recortarla, ecualizarla,
comprimir su dinámica, pasarla a mono, mezclarla con ruido, o promediar las
copias de varios dispositivos (colusión). Para cada caso se mide la detección
(z del dispositivo correcto) y, como control, la de un ID que no la tiene.

    python3 marca/banco.py [--esquema actual] [--segundos 30] [--solo rock,pop] [--colusion]

«actual» es signet/marca.py; marca/esquemas/ guarda los prototipos que se
comparan con ella.
"""
import argparse
import importlib
import os
import subprocess
import sys
import tempfile

import numpy as np

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(AQUI))
from signet import audio  # noqa: E402

FR = 44100
ID = "0123456789abcdef"
OTROS = ["fedcba9876543210", "00112233445566ff"]
UMBRAL = None    # el del esquema (marca.UMBRAL)


def ffmpeg(x, entrada=(), salida=(), fr=FR):
    """Pasa x por ffmpeg: -i wav [entrada] -> formato -> wav 44,1 kHz."""
    with tempfile.TemporaryDirectory() as d:
        a, b, c = (os.path.join(d, n) for n in ("a.wav", "b.mka", "c.wav"))
        audio.escribir_wav(a, x, fr)
        if salida:
            subprocess.run(["ffmpeg", "-loglevel", "fatal", "-y", "-i", a, *salida, b], check=True)
            a = b
        subprocess.run(["ffmpeg", "-loglevel", "fatal", "-y", "-i", a, *entrada,
                        "-ar", str(FR), "-ac", "2", "-sample_fmt", "s16", c], check=True)
        y, _ = audio.leer_wav(c)
    return y


def ataques():
    def codec(*args):
        return lambda x: ffmpeg(x, salida=args)

    def filtro(f):
        return lambda x: ffmpeg(x, entrada=("-af", f))

    def ruido(snr_db):
        def f(x):
            p = np.mean(x ** 2)
            return x + np.random.default_rng(3).normal(0, np.sqrt(p / 10 ** (snr_db / 10)), x.shape)
        return f

    return [
        ("ninguno", lambda x: x),
        ("grabación analógica", lambda x: audio_marca.simular_grabacion(x, FR)),
        ("MP3 128k", codec("-c:a", "libmp3lame", "-b:a", "128k")),
        ("MP3 64k", codec("-c:a", "libmp3lame", "-b:a", "64k")),
        ("AAC 128k", codec("-c:a", "aac", "-b:a", "128k")),
        ("Opus 64k", codec("-c:a", "libopus", "-b:a", "64k")),
        ("Opus 32k", codec("-c:a", "libopus", "-b:a", "32k")),
        ("Vorbis q3", codec("-c:a", "libvorbis", "-q:a", "3")),
        ("a 22,05 kHz y vuelta", filtro("aresample=22050,aresample=44100")),
        ("velocidad +1 %", filtro(f"asetrate={int(FR * 1.01)},aresample={FR}")),
        ("tempo +3 % (mismo tono)", filtro("atempo=1.03")),
        ("recorte: sin los 10 s primeros", lambda x: x[10 * FR:]),
        ("ecualizador (graves +6, agudos -6)", filtro("bass=g=6,treble=g=-6")),
        ("compresor de dinámica", filtro("acompressor=threshold=0.1:ratio=6:attack=5:release=50")),
        ("mono", lambda x: np.repeat(x.mean(axis=1, keepdims=True), 2, axis=1)),
        ("ruido a 20 dB", ruido(20)),
        ("MP3 128k tras grabación", lambda x: ffmpeg(audio_marca.simular_grabacion(x, FR),
                                                     salida=("-c:a", "libmp3lame", "-b:a", "128k"))),
    ]


def _cargar(esquema):
    global audio_marca
    sys.path.insert(0, AQUI)
    audio_marca = importlib.import_module(
        "signet.marca" if esquema == "actual" else f"esquemas.{esquema}")


# -- Ataques pensados para esta marca (conocen el esquema) ------------------------
def _por_tramas(copias, fn):
    """STFT con la rejilla de la marca (N, H, ventana): fn(k, [X de cada copia])
    da el espectro nuevo de la trama k. Reconstrucción por solapamiento."""
    from signet import marca as m
    n, canales = copias[0].shape
    tramas = (n + m.N) // m.H + 1
    pads = [np.concatenate([np.zeros((m.N, canales)), c,
                            np.zeros((tramas * m.H + m.N - n, canales))]) for c in copias]
    out = np.zeros_like(pads[0])
    for k in range(tramas):
        X = [np.fft.rfft(p[k * m.H:k * m.H + m.N] * m.VENTANA[:, None], axis=0) for p in pads]
        out[k * m.H:k * m.H + m.N] += np.fft.irfft(fn(k, X), m.N, axis=0) * m.VENTANA[:, None]
    return np.clip(out[m.N:m.N + n], -1, 1)


def _dither(a_db):
    """En cada casilla de la marca (las mismas bandas y tramas), una ganancia
    aleatoria de ±a dB: ruido del mismo tipo que la marca, donde vive."""
    from signet import marca as m

    def f(x):
        rng = np.random.default_rng(5)

        def fn(k, X):
            g = np.ones(m.N // 2 + 1)
            u = rng.uniform(-a_db, a_db, m.CASILLAS)
            g[m.B0:m.B0 + m.CASILLAS * m.ANCHO] = np.repeat(10 ** (u / 20), m.ANCHO)
            return X[0] * g[:, None]
        return _por_tramas([x], fn)
    return f


def _deformar(velocidad):
    """Cambia la velocidad a lo largo del tiempo: velocidad(t) por muestra."""
    def f(x):
        n = len(x)
        v = velocidad(np.arange(n) / FR)
        pos = np.cumsum(v)
        pos = pos[pos < n - 1]
        return np.stack([np.interp(pos, np.arange(n), x[:, c]) for c in range(x.shape[1])], 1)
    return f


def _a_trozos(t):
    rng = np.random.default_rng(9)
    tramos = rng.uniform(0.95, 1.05, int(t.max() / 1.5) + 2)
    return tramos[(t / 1.5).astype(int)]


def ataques_dedicados():
    return [
        ("ninguno", lambda x: x),
        ("ruido en las casillas ±1 dB", _dither(1.0)),
        ("ruido en las casillas ±2 dB", _dither(2.0)),
        ("ruido en las casillas ±3 dB", _dither(3.0)),
        ("velocidad a trozos ±5 % (1,5 s)", _deformar(_a_trozos)),
        ("«wow» ±2 % (periodo 4 s)", _deformar(lambda t: 1 + 0.02 * np.sin(2 * np.pi * t / 4))),
        ("tono +2 % (mismo tempo)", lambda x: ffmpeg(x, entrada=(
            "-af", f"asetrate={int(FR * 1.02)},aresample={FR},atempo={1 / 1.02:.6f}"))),
        ("tono -3 % (mismo tempo)", lambda x: ffmpeg(x, entrada=(
            "-af", f"asetrate={int(FR * 0.97)},aresample={FR},atempo={1 / 0.97:.6f}"))),
    ]


def _coste(x, g):
    """SNR del audio atacado frente al original sin marca (si siguen alineados)."""
    if len(g) != len(x):
        return None
    return float(10 * np.log10(np.sum(x ** 2) / max(np.sum((x - g) ** 2), 1e-12)))


def procesar(trabajo):
    nombre, esquema, segundos, colusion, dedicados, alfa = trabajo
    fuerza = {} if alfa is None else {"alfa": alfa}
    _cargar(esquema)
    x, _ = audio.leer_wav(os.path.join(AQUI, "musica", nombre + ".wav"))
    ini = min(30 * FR, max(0, len(x) - int(segundos * FR)))
    x = x[ini:ini + int(segundos * FR)]
    y = audio_marca.incrustar(x, ID, **fuerza)
    w = y - x
    calidad = 10 * np.log10(np.sum(x ** 2) / np.sum(w ** 2))
    filas = {}
    for n, f in (ataques_dedicados() if dedicados else ataques()):
        g = f(y)
        z = audio_marca.puntuacion(g, ID, FR)[0]
        zf = max(audio_marca.puntuacion(g, o, FR)[0] for o in OTROS)
        filas[n] = (z, zf, _coste(x, g))
    if dedicados:
        ids = [ID, "c1", "c2", "c3", "c4"]
        copias = [audio_marca.incrustar(x, i, **fuerza) for i in ids]
        for nombre_c, g in (
                ("mediana de 3 copias", np.median(np.stack(copias[:3]), axis=0)),
                ("mínimo por casilla de 3 copias", _por_tramas(copias[:3], lambda k, X: (
                    np.min(np.abs(np.stack(X)), axis=0) * np.exp(1j * np.angle(X[0]))))),
                ("media de 5 copias", sum(copias) / 5)):
            filas[nombre_c] = (audio_marca.puntuacion(g, ID, FR)[0],
                               audio_marca.puntuacion(g, "ajeno", FR)[0], _coste(x, g))
    if colusion:
        for k in (2, 3):
            ids = [ID] + OTROS[:k - 1]
            media = sum(audio_marca.incrustar(x, i, **fuerza) for i in ids) / k
            filas[f"colusión de {k} copias"] = (
                min(audio_marca.puntuacion(media, i, FR)[0] for i in ids),
                audio_marca.puntuacion(media, "aaaaaaaaaaaaaaaa", FR)[0], _coste(x, media))
    print(f"  {nombre}: listo", file=sys.stderr)
    return nombre, calidad, filas


def main():
    from multiprocessing import Pool
    p = argparse.ArgumentParser()
    p.add_argument("--esquema", default="actual")
    p.add_argument("--segundos", type=float, default=30)
    p.add_argument("--solo")
    p.add_argument("--colusion", action="store_true", help="también colusión de 2 y 3 copias")
    p.add_argument("--alfa", type=float, help="fuerza de la marca en dB (esquema actual)")
    p.add_argument("--dedicados", action="store_true",
                   help="los ataques que conocen el esquema, en lugar de los habituales")
    a = p.parse_args()
    nombres = sorted(f[:-4] for f in os.listdir(os.path.join(AQUI, "musica")) if f.endswith(".wav"))
    if a.solo:
        nombres = [n for n in nombres if n in a.solo.split(",")]
    trabajos = []
    for nombre in nombres:
        trabajos.append((nombre, a.esquema, a.segundos, a.colusion, a.dedicados, a.alfa))
    with Pool(min(len(trabajos), os.cpu_count() or 1)) as pool:
        res = pool.map(procesar, trabajos)
    tabla = {}
    for nombre, _, filas in res:
        for n, v in filas.items():
            tabla.setdefault(n, {})[nombre] = v
    calidad = [c for _, c, _ in res]
    sys.path.insert(0, AQUI)
    print(f"Esquema «{a.esquema}», {len(nombres)} canciones de {a.segundos:.0f} s; "
          f"marca a {np.mean(calidad):.1f} dB por debajo de la música (media)")
    print(f"{'ataque':<36}" + "".join(f"{n[:8]:>9}" for n in nombres) +
          f"{'detecta':>9}{'falso máx':>10}{'coste':>8}")
    for n, filas in tabla.items():
        zs = [filas[c][0] for c in nombres]
        fs = [filas[c][1] for c in nombres]
        costes = [filas[c][2] for c in nombres if len(filas[c]) > 2 and filas[c][2] is not None]
        umbral = getattr(importlib.import_module("signet.marca" if a.esquema == "actual"
                                                 else f"esquemas.{a.esquema}"), "UMBRAL", 6.0)
        ok = sum(z > umbral for z in zs)
        coste = f"{np.median(costes):6.1f}dB" if costes else "      —"
        print(f"{n:<36}" + "".join(f"{z:9.1f}" for z in zs) + f"{ok:>6}/{len(zs)}{max(fs):10.1f}"
              f"{coste:>8}")
    print("coste: SNR del audio atacado frente al original sin marca (mediana; «—» si el "
          "ataque cambia la duración). La marca sola está a unos 27 dB.")


if __name__ == "__main__":
    main()
