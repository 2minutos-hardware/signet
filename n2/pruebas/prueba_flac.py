#!/usr/bin/env python3
"""Prueba el decodificador FLAC del módulo (n2/modulo/signet_flac.c).

Codifica señales variadas con libFLAC (signet/flac.py), en todos los niveles
de compresión, en mono y estéreo, las decodifica con prueba_flac (el
decodificador del módulo compilado en espacio de usuario, con ASan y UBSan) y
exige que salga exactamente el PCM original, muestra a muestra. Después
comprueba que las tramas dañadas, cortadas o que no casan con las reglas se
rechazan sin leer fuera de la trama.

    python3 n2/pruebas/prueba_flac.py
"""
import os
import struct
import subprocess
import sys

import numpy as np

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(AQUI)))
from signet import audio, flac  # noqa: E402

PROG = os.path.join(AQUI, "prueba_flac")


def codificar(x, fr, bloque, nivel):
    """libFLAC, sin sus mensajes de depuración (algunas versiones los sacan)."""
    sys.stderr.flush()
    copia = os.dup(2)
    nulo = os.open(os.devnull, os.O_WRONLY)
    os.dup2(nulo, 2)
    try:
        return flac.codificar(x, fr, bloque, nivel)[1]
    finally:
        os.dup2(copia, 2)
        os.close(copia)
        os.close(nulo)


def decodificar(tramas, frecuencia, canales):
    entrada = struct.pack("<II", frecuencia, canales) + b"".join(
        struct.pack("<I", len(t)) + t for t in tramas)
    r = subprocess.run([PROG], input=entrada, capture_output=True)
    return r.returncode, r.stdout, r.stderr.decode()


def senales(fr):
    g = np.random.default_rng(7)
    n = fr * 3 + 1234                          # la última trama, incompleta
    t = np.arange(n) / fr
    demo = np.round(np.clip(audio.cancion_demo(4.0, fr), -1, 1) * 32767).astype(np.int64)
    seno = np.round(30000 * np.sin(2 * np.pi * 440 * t)).astype(np.int64)
    ruido = g.integers(-32768, 32768, n)        # incomprimible: subtramas literales
    cuadrada = np.where((np.arange(n) // 50) % 2, 32767, -32768)
    gruesa = g.integers(-100, 100, n) * 256     # bits desperdiciados
    silencio = np.zeros(n, dtype=np.int64)      # subtramas constantes
    quieta = g.integers(-3, 4, n)               # residuos muy pequeños
    yield "demo", demo
    yield "seno+ruido", np.stack([seno, ruido], 1)
    yield "igual L=R", np.stack([seno, seno], 1)
    yield "opuestas L=-R", np.stack([seno, -seno], 1)
    yield "cuadrada extrema", np.stack([cuadrada, -cuadrada - 1], 1)
    yield "bits desperdiciados", np.stack([gruesa, gruesa // 2], 1)
    yield "silencio/quieta", np.stack([silencio, quieta], 1)
    yield "mono seno", seno[:, None]
    yield "mono ruido", ruido[:, None]
    yield "mono demo", demo[:, :1]
    yield "4 canales", np.stack([seno, ruido, gruesa, quieta], 1)


def main():
    subprocess.run(["make", "-s", "-C", AQUI, "prueba_flac"], check=True)
    fallos = 0
    casos = 0
    for fr in (44100, 48000, 22050, 37800):    # 37800: frecuencia fuera de tabla
        for nombre, x in senales(fr):
            x = x.astype(np.int16)
            for nivel in range(9):
                for bloque in ((4096, 1152, 192, 4608) if nivel in (0, 5, 8) else (4096,)):
                    tramas = codificar(x, fr, bloque, nivel)
                    rc, pcm, err = decodificar(tramas, fr, x.shape[1])
                    casos += 1
                    ok = rc == 0 and pcm == x.astype("<i2").tobytes()
                    if not ok:
                        fallos += 1
                        print(f"  ‼ {nombre}, {fr} Hz, nivel {nivel}, bloque {bloque}: "
                              f"rc={rc} {err.strip()[:300]}")
    print(f"  ✓ {casos - fallos} de {casos} codificaciones salen idénticas al original")

    # Tramas que hay que rechazar
    fr = 44100
    x = (np.round(np.clip(audio.cancion_demo(2.0, fr), -1, 1) * 32767)).astype(np.int16)
    tramas = codificar(x, fr, 4096, 8)
    t = tramas[3]
    g = np.random.default_rng(1)
    malas = 0
    for i in range(400):                       # un bit cambiado en cualquier sitio
        b = bytearray(t)
        p = int(g.integers(0, len(b) * 8))
        b[p // 8] ^= 0x80 >> (p % 8)
        rc, _, err = decodificar([bytes(b)], fr, 2)
        if rc != 1 or "AddressSanitizer" in err or "runtime error" in err:
            malas += 1
            print(f"  ‼ bit {p} cambiado: rc={rc} {err[:200]}")
    for corte in list(range(0, 40)) + list(range(len(t) - 40, len(t))):
        rc, _, err = decodificar([t[:corte]], fr, 2)
        if rc != 1 or "AddressSanitizer" in err or "runtime error" in err:
            malas += 1
            print(f"  ‼ cortada a {corte}: rc={rc} {err[:200]}")
    for i in range(3000):                      # basura (con cabecera válida a veces)
        n = int(g.integers(1, 3000))
        b = bytearray(g.integers(0, 256, n, dtype=np.uint8).tobytes())
        if i % 2:
            k = flac.tam_cabecera_trama(t)
            b[:k] = t[:k]
        rc, _, err = decodificar([bytes(b)], fr, 2)
        if rc not in (0, 1) or "AddressSanitizer" in err or "runtime error" in err:
            malas += 1
            print(f"  ‼ basura {i}: rc={rc} {err[:300]}")
    for f, c in ((48000, 2), (fr, 1), (fr, 3)):  # no casa con las reglas
        rc, _, _ = decodificar([t], f, c)
        if rc != 1:
            malas += 1
            print(f"  ‼ aceptada con {f} Hz y {c} canales")
    print(f"  ✓ tramas dañadas, cortadas, basura o ajenas a las reglas: "
          f"{'todas rechazadas sin errores de memoria' if not malas else f'{malas} PROBLEMAS'}")

    # El formato: cifrado selectivo de ida y vuelta, en los dos códecs, y la
    # cabecera FLAC en claro autenticada.
    from signet import formato
    clave = bytes(range(32))
    cab = {"audio": {"codec": "flac", "frecuencia": fr, "canales": 2,
                     "muestras_por_trama": 4410, "muestras": len(x)},
           "reglas": {"nivel_minimo": "N2"}}
    cifradas = formato.cifrar_tramas_flac(codificar(x, fr, 4410, 8), clave)
    ok = np.array_equal(formato.descifrar_audio(cab, cifradas, clave), x)
    cab_pcm = {**cab, "audio": {**cab["audio"], "codec": "pcm_s16le"}}
    cifradas_pcm = formato.cifrar_tramas(x.astype("<i2").tobytes(), 4410 * 4, clave)
    ok &= np.array_equal(formato.descifrar_audio(cab_pcm, cifradas_pcm, clave), x)
    r1, r2 = formato.reglas_binarias(cab, 5), formato.reglas_binarias(cab_pcm, 5)
    ok &= r1[6] == 4 and r2[6] == 0 and formato.etiqueta(r1) != formato.etiqueta(r2)
    t = bytearray(cifradas[1]); t[13 + 3] ^= 0x10   # la cabecera FLAC, en claro
    try:
        formato.descifrar_tramas_flac([cifradas[0], bytes(t)], clave)
        ok = False
    except Exception:
        pass
    tam = sum(map(len, cifradas)) / sum(map(len, cifradas_pcm))
    print(f"  {'✓' if ok else '‼'} formato: ida y vuelta en FLAC y PCM, el códec cambia la "
          f"etiqueta, la cabecera en claro está autenticada; FLAC ocupa el {100 * tam:.0f} % del PCM")
    malas += not ok
    sys.exit(1 if fallos or malas else 0)


if __name__ == "__main__":
    main()
