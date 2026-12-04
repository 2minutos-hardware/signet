"""La marca v1 (hasta diciembre de 2026), para compararla en marca/banco.py.

Marca de agua del dispositivo, incrustada al reproducir.

Prototipo sencillo de espectro ensanchado: se suma al audio una secuencia
pseudoaleatoria de +1/-1 derivada del ID del dispositivo, con una amplitud que
sigue el volumen de la música (más fuerte donde hay más música, para
enmascararla). Para detectarla se correlaciona la grabación con la secuencia de
cada candidato; la búsqueda por desfase permite encontrarla aunque la
grabación empiece antes o después.

Una marca de agua comercial usaría un modelo psicoacústico y resistiría además
compresión y remuestreo; esta solo pretende demostrar la idea.
"""
import hashlib

import numpy as np

FUERZA = 0.004  # relativo al volumen local (~43 dB por debajo de la música)
MINIMO = 0.0003  # suelo para que también haya marca en los silencios
UMBRAL = 6.0


def _secuencia(id_disp: str, n: int) -> np.ndarray:
    """+1/-1 por muestra. Es la misma que genera el módulo N2 en C
    (n2/modulo/signet_marca.c): el bloque b de 256 muestras sale de
    SHA-256("marca" || id || b en big-endian de 32 bits), bit a bit empezando
    por el más significativo."""
    prefijo = b"marca" + id_disp.encode()
    bloques = (n + 255) // 256
    bits = np.unpackbits(np.frombuffer(
        b"".join(hashlib.sha256(prefijo + b.to_bytes(4, "big")).digest()
                 for b in range(bloques)), dtype=np.uint8))
    return bits[:n].astype(np.float64) * 2 - 1


def _envolvente(mono: np.ndarray, ventana: int = 1024) -> np.ndarray:
    k = np.ones(ventana) / ventana
    return np.convolve(np.abs(mono), k, mode="same")


def incrustar(audio: np.ndarray, id_disp: str) -> np.ndarray:
    """audio: float en [-1, 1], forma (muestras, canales)."""
    mono = audio.mean(axis=1)
    w = _secuencia(id_disp, len(mono)) * (FUERZA * _envolvente(mono) + MINIMO)
    return np.clip(audio + w[:, None], -1.0, 1.0)


def puntuacion(grabacion: np.ndarray, id_disp: str, desfase_max: int):
    """Devuelve (z, desfase). z > ~6 indica que la marca está presente."""
    y = np.diff(grabacion.mean(axis=1))           # blanqueo sencillo
    n_pn = max(len(y) - desfase_max, 1)
    pn = np.diff(_secuencia(id_disp, n_pn + 1))
    n = 1 << int(np.ceil(np.log2(len(y) + len(pn))))
    corr = np.fft.irfft(np.fft.rfft(y, n) * np.conj(np.fft.rfft(pn, n)), n)
    ventana = corr[:desfase_max + 1]
    i = int(np.argmax(ventana))
    resto = np.delete(ventana, i)
    z = (ventana[i] - resto.mean()) / (resto.std() + 1e-12)
    return float(z), i


def simular_grabacion(audio: np.ndarray, frecuencia: int, seed: int = 7) -> np.ndarray:
    """Imita grabar la salida analógica: retraso, volumen distinto, filtrado y ruido."""
    rng = np.random.default_rng(seed)
    retraso = np.zeros((int(0.31 * frecuencia), audio.shape[1]))
    x = np.concatenate([retraso, audio]) * 0.7
    # paso bajo suave (~15 kHz), como una cadena analógica normal
    a = 0.35
    x[1:] = (1 - a) * x[1:] + a * x[:-1]
    x += rng.normal(0, 10 ** (-60 / 20), x.shape)
    return np.clip(np.round(x * 32767) / 32767, -1, 1)
