"""FLAC con libFLAC (por ctypes): codificar en tramas sueltas, y decodificar
para el reproductor N3.

En un .signet con códec FLAC, cada trama es una trama FLAC completa: su
cabecera va en claro (autenticada) y el resto, cifrado. Los niveles N2 y N1 la
decodifican dentro del kernel o del TEE con su propio decodificador
(n2/modulo/signet_flac.c), porque descomprimir fuera dejaría la música en claro.
"""
import ctypes
import ctypes.util
import struct

import numpy as np

_lib = None
_ESCRIBIR = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte),
                             ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)
_LEER = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte),
                         ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p)
_RECIBIR = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
                            ctypes.POINTER(ctypes.POINTER(ctypes.c_int32)), ctypes.c_void_p)
_ERROR = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p)


def _libflac():
    """libFLAC, cargada la primera vez que hace falta (leer la cabecera de una
    trama no la necesita)."""
    global _lib
    if _lib:
        return _lib
    ruta = ctypes.util.find_library("FLAC")
    if not ruta:
        raise ImportError("hace falta libFLAC (paquete libflac14 o libflac12t64)")
    lib = ctypes.CDLL(ruta)
    vp, u32 = ctypes.c_void_p, ctypes.c_uint32
    lib.FLAC__stream_encoder_new.restype = vp
    for f in ("channels", "bits_per_sample", "sample_rate", "compression_level", "blocksize"):
        getattr(lib, f"FLAC__stream_encoder_set_{f}").argtypes = [vp, u32]
    for f in ("streamable_subset", "verify"):
        getattr(lib, f"FLAC__stream_encoder_set_{f}").argtypes = [vp, ctypes.c_int]
    lib.FLAC__stream_encoder_set_total_samples_estimate.argtypes = [vp, ctypes.c_uint64]
    lib.FLAC__stream_encoder_init_stream.argtypes = [vp, _ESCRIBIR, vp, vp, vp, vp]
    lib.FLAC__stream_encoder_process_interleaved.argtypes = [vp, ctypes.POINTER(ctypes.c_int32), u32]
    for f in ("finish", "delete"):
        getattr(lib, f"FLAC__stream_encoder_{f}").argtypes = [vp]
    lib.FLAC__stream_decoder_new.restype = vp
    lib.FLAC__stream_decoder_init_stream.argtypes = [vp, _LEER, vp, vp, vp, vp, _RECIBIR, vp,
                                                     _ERROR, vp]
    for f in ("process_until_end_of_stream", "finish", "delete"):
        getattr(lib, f"FLAC__stream_decoder_{f}").argtypes = [vp]
    _lib = lib
    return lib


def codificar(pcm16: np.ndarray, frecuencia: int, muestras_por_trama: int = 4096,
              nivel: int = 5):
    """PCM de 16 bits (muestras x canales, int) -> (cabecera FLAC, [tramas]).

    La cabecera es "fLaC" y los bloques de metadatos (STREAMINFO); cada trama
    es una trama FLAC entera, de `muestras_por_trama` muestras por canal (la
    última, menos)."""
    _lib = _libflac()
    canales = pcm16.shape[1]
    enc = _lib.FLAC__stream_encoder_new()
    if not enc:
        raise MemoryError
    cabecera, tramas = bytearray(), []

    def escribir(_e, buf, n, muestras, _trama, _cd):
        datos = ctypes.string_at(buf, n)
        if muestras:
            tramas.append(datos)          # libFLAC entrega cada trama entera
        else:
            cabecera.extend(datos)
        return 0

    cb = _ESCRIBIR(escribir)
    try:
        _lib.FLAC__stream_encoder_set_channels(enc, canales)
        _lib.FLAC__stream_encoder_set_bits_per_sample(enc, 16)
        _lib.FLAC__stream_encoder_set_sample_rate(enc, frecuencia)
        _lib.FLAC__stream_encoder_set_compression_level(enc, nivel)
        _lib.FLAC__stream_encoder_set_blocksize(enc, muestras_por_trama)
        _lib.FLAC__stream_encoder_set_streamable_subset(enc, 1)
        _lib.FLAC__stream_encoder_set_verify(enc, 1)
        _lib.FLAC__stream_encoder_set_total_samples_estimate(enc, len(pcm16))
        if _lib.FLAC__stream_encoder_init_stream(enc, cb, None, None, None, None) != 0:
            raise RuntimeError("libFLAC no ha podido empezar a codificar")
        datos = np.ascontiguousarray(pcm16.astype(np.int32))
        if not _lib.FLAC__stream_encoder_process_interleaved(
                enc, datos.ctypes.data_as(ctypes.POINTER(ctypes.c_int32)), len(datos)):
            raise RuntimeError("libFLAC ha fallado al codificar")
        if not _lib.FLAC__stream_encoder_finish(enc):
            raise RuntimeError("libFLAC: la verificación ha fallado")
    finally:
        _lib.FLAC__stream_encoder_delete(enc)
    return bytes(cabecera), tramas


def tam_cabecera_trama(trama: bytes) -> int:
    """Bytes de la cabecera de una trama FLAC (hasta su CRC-8, incluido):
    lo que va en claro en un .signet."""
    if len(trama) < 6 or trama[0] != 0xFF or (trama[1] & 0xFE) != 0xF8:
        raise ValueError("no es una trama FLAC")
    p = 4
    # número de trama/muestra en UTF-8 «extendido»
    b = trama[p]
    n = 0 if b < 0x80 else next(k for k in range(1, 7) if not (b << k) & 0x80)
    p += 1 + max(n - 1, 0)
    bs, fr = trama[2] >> 4, trama[2] & 15
    p += 1 if bs == 6 else 2 if bs == 7 else 0
    p += 1 if fr == 12 else 2 if fr in (13, 14) else 0
    return p + 1                              # + CRC-8


def _streaminfo(frecuencia, canales, muestras_por_trama, muestras):
    """«fLaC» y un STREAMINFO hecho a mano para el decodificador de libFLAC:
    sin la MD5 del audio (el .signet no la guarda) ni tamaños de trama."""
    bits = (frecuencia << 44) | ((canales - 1) << 41) | (15 << 36) | muestras
    return (b"fLaC" + bytes([0x80, 0, 0, 34]) +
            struct.pack(">HH", muestras_por_trama, muestras_por_trama) + bytes(6) +
            bits.to_bytes(8, "big") + bytes(16))


def decodificar(tramas, frecuencia: int, canales: int, muestras_por_trama: int,
                muestras: int) -> np.ndarray:
    """Tramas FLAC completas -> PCM de 16 bits (muestras x canales) con libFLAC
    (el reproductor N3). Falla ante cualquier error, en vez de saltar tramas."""
    _lib = _libflac()
    datos = memoryview(_streaminfo(frecuencia, canales, muestras_por_trama, muestras)
                       + b"".join(tramas))
    pos, partes, errores = [0], [], []

    def leer(_d, buf, n, _cd):
        k = min(n[0], len(datos) - pos[0])
        if not k:
            n[0] = 0
            return 1                          # fin del flujo
        ctypes.memmove(buf, bytes(datos[pos[0]:pos[0] + k]), k)
        pos[0] += k
        n[0] = k
        return 0

    def recibir(_d, cab, buf, _cd):
        bloque, _fr, c = cab[0], cab[1], cab[2]
        if c != canales:
            errores.append("número de canales distinto")
            return 1
        partes.append(np.stack([np.ctypeslib.as_array(buf[i], (bloque,)).copy()
                                for i in range(c)], 1))
        return 0

    def error(_d, estado, _cd):
        errores.append(f"estado {estado}")

    cb = (_LEER(leer), _RECIBIR(recibir), _ERROR(error))
    dec = _lib.FLAC__stream_decoder_new()
    if not dec:
        raise MemoryError
    try:
        if _lib.FLAC__stream_decoder_init_stream(dec, cb[0], None, None, None, None,
                                                 cb[1], None, cb[2], None) != 0:
            raise RuntimeError("libFLAC no ha podido empezar a decodificar")
        ok = _lib.FLAC__stream_decoder_process_until_end_of_stream(dec)
        _lib.FLAC__stream_decoder_finish(dec)
    finally:
        _lib.FLAC__stream_decoder_delete(dec)
    pcm = np.concatenate(partes) if partes else np.zeros((0, canales), np.int32)
    if not ok or errores or len(pcm) != muestras:
        raise ValueError("FLAC no válido" + (f" ({errores[0]})" if errores else ""))
    return pcm.astype(np.int16)
