#!/usr/bin/env python3
"""Prueba el codificador SBC del módulo (n2/modulo/signet_sbc.c).

Codifica con él (compilado con ASan y UBSan) y decodifica con libsbc, el
decodificador de referencia de BlueZ, que comprueba el CRC de cada trama. La
calidad (SNR frente al original) tiene que ser la del codificador de libsbc
con la misma configuración, a 1 dB. Con la canción de demo y, si se han
descargado (marca/descargar_musica.py), con grabaciones reales; en estéreo
y mono, a 44,1 y 48 kHz y con varios bitpool.

    python3 n2/pruebas/prueba_sbc.py
"""
import ctypes
import ctypes.util
import os
import subprocess
import sys

import numpy as np

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(os.path.dirname(AQUI))
sys.path.insert(0, RAIZ)
from signet import audio  # noqa: E402

lib = ctypes.CDLL(ctypes.util.find_library("sbc") or "libsbc.so.1")


class Sbc(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_ulong), ("frequency", ctypes.c_uint8),
                ("blocks", ctypes.c_uint8), ("subbands", ctypes.c_uint8),
                ("mode", ctypes.c_uint8), ("allocation", ctypes.c_uint8),
                ("bitpool", ctypes.c_uint8), ("endian", ctypes.c_uint8),
                ("priv", ctypes.c_void_p), ("priv_alloc_base", ctypes.c_void_p)]


FREC = {16000: 0, 32000: 1, 44100: 2, 48000: 3}
fallos = 0


def ok(c, t):
    global fallos
    print(f"  {'✓' if c else '‼'} {t}")
    fallos += not c


def libsbc(frec, canales, bitpool):
    s = Sbc()
    lib.sbc_init(ctypes.byref(s), 0)
    s.frequency, s.blocks, s.subbands = FREC[frec], 3, 1          # 16 bloques, 8 subbandas
    s.mode = 3 if canales == 2 else 0                              # conjunto o mono
    s.allocation, s.bitpool, s.endian = 0, bitpool, 0              # sonoridad, LE
    return s


def codificar_ref(x, frec, bitpool):
    s = libsbc(frec, x.shape[1], bitpool)
    pcm = x.astype("<i2").tobytes()
    salida, p = bytearray(), 0
    buf = ctypes.create_string_buffer(512)
    escrito = ctypes.c_ssize_t()
    while p < len(pcm):
        trozo = pcm[p:p + 128 * 2 * x.shape[1]].ljust(128 * 2 * x.shape[1], b"\0")
        n = lib.sbc_encode(ctypes.byref(s), trozo, len(trozo), buf, 512, ctypes.byref(escrito))
        if n <= 0:
            break
        salida += buf.raw[:escrito.value]
        p += n
    lib.sbc_finish(ctypes.byref(s))
    return bytes(salida)


def decodificar(sbc, frec, canales):
    """libsbc: devuelve el PCM, o None si alguna trama no vale (CRC, cabecera)."""
    s = libsbc(frec, canales, 2)
    salida, p = bytearray(), 0
    buf = ctypes.create_string_buffer(8192)
    escrito = ctypes.c_size_t()
    while p < len(sbc):
        n = lib.sbc_decode(ctypes.byref(s), sbc[p:], len(sbc) - p, buf, 8192,
                           ctypes.byref(escrito))
        if n <= 0:
            lib.sbc_finish(ctypes.byref(s))
            return None
        salida += buf.raw[:escrito.value]
        p += n
    lib.sbc_finish(ctypes.byref(s))
    return np.frombuffer(bytes(salida), "<i2").reshape(-1, canales).astype(np.float64)


def snr(x, y):
    if y is None or len(y) < len(x) // 2:
        return float("nan")
    x = x.astype(np.float64)
    mejor = -99.0
    for retardo in range(60, 90):                  # el de SBC de 8 subbandas: 73
        n = min(len(x), len(y) - retardo) - 256
        e = np.sum((x[:n] - y[retardo:retardo + n]) ** 2)
        mejor = max(mejor, 10 * np.log10(np.sum(x[:n] ** 2) / max(e, 1e-9)))
    return mejor


def main():
    subprocess.run(["make", "-s", "-C", AQUI, "prueba_sbc"], check=True)
    senales = [("demo", np.round(audio.cancion_demo(6.0) * 32767).astype(np.int16))]
    musica = os.path.join(RAIZ, "marca", "musica")
    for n in ("piano", "rock", "pop"):
        ruta = os.path.join(musica, n + ".wav")
        if os.path.exists(ruta):
            x, _ = audio.leer_wav(ruta)
            senales.append((n, np.round(x[40 * 44100:48 * 44100] * 32767).astype(np.int16)))
    for nombre, x in senales:
        for frec, canales, bitpool in ((44100, 2, 53), (48000, 2, 51), (44100, 2, 35),
                                       (44100, 1, 31), (48000, 2, 2), (44100, 2, 128)):
            xc = x if canales == 2 else x[:, :1]
            r = subprocess.run([os.path.join(AQUI, "prueba_sbc"), str(frec), str(canales),
                                str(bitpool)], input=xc.astype("<i2").tobytes(),
                               capture_output=True)
            if r.returncode or r.stderr:
                ok(False, f"{nombre}: prueba_sbc ha fallado: {r.stderr.decode()[:500]}")
                continue
            y = decodificar(r.stdout, frec, canales)
            ref = decodificar(codificar_ref(xc, frec, bitpool), frec, canales)
            if y is None:
                ok(False, f"{nombre} {frec} Hz, {canales} c., bitpool {bitpool}: libsbc la rechaza")
                continue
            s, sr = snr(xc, y), snr(xc, ref)
            ok(not np.isnan(sr) and s >= sr - 1.0, f"{nombre:<5} {frec} Hz, {canales} c., bitpool {bitpool:>3}: "
               f"SNR {s:5.1f} dB (libsbc: {sr:5.1f})")

    # Paquetes A2DP: cabecera RTP, número de tramas, MTU; y que las tramas,
    # juntas, son las mismas que sin empaquetar.
    x = senales[0][1]
    for mtu in (895, 672, 200):
        r = subprocess.run([os.path.join(AQUI, "prueba_sbc"), "44100", "2", "53", str(mtu)],
                           input=x.astype("<i2").tobytes(), capture_output=True)
        b, p, sec, ts, tramas, buenos = r.stdout, 0, None, None, b"", r.returncode == 0
        while p + 2 <= len(b):
            n = b[p] << 8 | b[p + 1]
            q = b[p + 2:p + 2 + n]
            p += 2 + n
            cuenta = q[12] & 0x0f
            s_, t_ = q[2] << 8 | q[3], int.from_bytes(q[4:8], "big")
            buenos &= (n <= mtu and q[0] == 0x80 and q[1] == 96 and 1 <= cuenta <= 15 and
                       (sec is None or (s_ == (sec + 1) & 0xffff and t_ == ts)))
            sec, ts = s_, t_ + 128 * cuenta
            tramas += q[13:]
        y = decodificar(tramas, 44100, 2)
        ref = subprocess.run([os.path.join(AQUI, "prueba_sbc"), "44100", "2", "53"],
                             input=x.astype("<i2").tobytes(), capture_output=True).stdout
        ok(buenos and tramas == ref and y is not None,
           f"A2DP con MTU {mtu}: {sec + 1 if sec is not None else 0} paquetes bien numerados, "
           f"cada uno ≤ MTU, y las mismas tramas que sin empaquetar")
    sys.exit(1 if fallos else 0)


if __name__ == "__main__":
    main()
