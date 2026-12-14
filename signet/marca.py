"""Marca de agua del dispositivo, incrustada al reproducir (versión 3).

Patchwork en casillas tiempo-frecuencia. El audio se analiza en tramas de la
STFT de N = 2048 muestras con salto H = 1024 y ventana raíz de Hann
(sen(pi n / N)). En cada trama, 32 casillas de 8 bins (de los bins 24 a 279:
entre ~0,5 y ~6 kHz a 44,1 kHz) suben o bajan ALFA dB según un chip derivado
de la clave de marca del dispositivo, W, y del número de trama. Todos los
canales llevan los mismos chips.

    chips de la trama k = SHA-256("signet-marca3" || W || k en big-endian u32)
    casilla t (0..31): bit t, del más significativo del primer byte; 1 = +ALFA

W son 32 bytes secretos: los saca la tienda de su secreto de marca y del ID
del dispositivo (signet/tienda.py) y se los da al dispositivo cifrados con su
clave D, así que solo los conocen la tienda y el entorno seguro del
dispositivo. Si los chips salieran del ID, que es público, cualquiera podría
estampar la marca de otro dispositivo en cualquier audio: serviría para
detectar, pero no para atribuir.

La trama k cubre las muestras [k H - N, k H) de la canción (con ceros antes
del principio). Como la marca está en la energía de bandas anchas y no en las
muestras, aguanta la compresión con pérdidas (MP3, AAC, Opus), el remuestreo,
la grabación analógica y los cambios de velocidad o tempo de unos pocos por
ciento; y como los chips dependen del número de trama, se encuentra aunque la
grabación sea un trozo cualquiera de la canción.

Detección: el logaritmo de la energía de cada casilla en la grabación, sin su
parte lenta (la música), se correlaciona con los chips del dispositivo,
buscando el desfase en toda la canción y la escala de tiempo (velocidad, que
también mueve las frecuencias, y tempo). z es el máximo normalizado de esa
correlación; con un ID ajeno no pasa de ~7 (calibrado con música real), y el
umbral es 10.

El módulo N2 y la TA de N1 hacen lo mismo con enteros
(n2/modulo/signet_marca.c), con un retardo de N muestras.
"""
import hashlib

import numpy as np

N, H = 2048, 1024
B0, ANCHO, CASILLAS = 24, 8, 32
ALFA = 0.75                 # dB (escuchas a ciegas: ±1 se oía, ±0,75 no; FASE2)
UMBRAL = 10.0
VENTANA = np.sin(np.pi * np.arange(N) / N)     # raíz de Hann periódica


def clave(w) -> bytes:
    """La clave de marca W (32 bytes). Un texto solo vale en pruebas y bancos:
    se convierte en una clave con SHA-256 (la de verdad la da la tienda)."""
    if isinstance(w, str):
        return hashlib.sha256(b"signet-marca-prueba" + w.encode()).digest()
    if len(w) != 32:
        raise ValueError("la clave de marca son 32 bytes")
    return bytes(w)


def chips(w, tramas: int, desde: int = 0) -> np.ndarray:
    """(tramas x 32) de +1/-1: los de las tramas desde .. desde+tramas-1."""
    pre = b"signet-marca3" + clave(w)
    d = b"".join(hashlib.sha256(pre + k.to_bytes(4, "big")).digest()
                 for k in range(desde, desde + tramas))
    bits = np.unpackbits(np.frombuffer(d, np.uint8)).reshape(tramas, 256)[:, :CASILLAS]
    return bits.astype(np.float64) * 2 - 1


def _ganancias(c: np.ndarray, alfa: float) -> np.ndarray:
    """(tramas x N/2+1): g - 1 en cada bin (cero fuera de las casillas)."""
    g = np.zeros((len(c), N // 2 + 1))
    gc = 10 ** (alfa * c / 20) - 1
    g[:, B0:B0 + CASILLAS * ANCHO] = np.repeat(gc, ANCHO, axis=1)
    return g


def incrustar(audio: np.ndarray, w, alfa: float = ALFA) -> np.ndarray:
    """audio: float en [-1, 1], forma (muestras, canales)."""
    n, canales = audio.shape
    tramas = (n + N) // H + 1
    g = _ganancias(chips(w, tramas), alfa)
    pad = np.concatenate([np.zeros((N, canales)), audio,
                          np.zeros((tramas * H + N - n, canales))])
    d = np.zeros_like(pad)
    for k in range(tramas):
        # la trama k cubre [k H - N, k H) de la canción = [k H, k H + N) de pad
        seg = pad[k * H:k * H + N] * VENTANA[:, None]
        X = np.fft.rfft(seg, axis=0) * g[k][:, None]
        d[k * H:k * H + N] += np.fft.irfft(X, N, axis=0) * VENTANA[:, None]
    return np.clip(audio + d[N:N + n], -1.0, 1.0)


# -- detección -------------------------------------------------------------------
def _espectro(grab: np.ndarray, salto: int) -> np.ndarray:
    x = grab.mean(axis=1)
    if len(x) < N:
        x = np.concatenate([x, np.zeros(N - len(x))])
    n = (len(x) - N) // salto + 1
    idx = np.arange(N)[None, :] + salto * np.arange(n)[:, None]
    return np.log(np.abs(np.fft.rfft(x[idx] * VENTANA, axis=1)) ** 2 + 1e-10)


def _casillas(P: np.ndarray, escala_f: float) -> np.ndarray:
    """Log-energía media de cada casilla, con los límites escalados en
    frecuencia (y sin los bins de los bordes)."""
    bins = np.arange(P.shape[1])
    out = np.empty((P.shape[0], CASILLAS))
    for t in range(CASILLAS):
        a = (B0 + t * ANCHO) * escala_f
        b = (B0 + (t + 1) * ANCHO) * escala_f
        m = (bins >= np.ceil(a + 0.5)) & (bins <= np.floor(b - 1.5))
        out[:, t] = P[:, m].mean(axis=1)
    return out


def _blanquear(L: np.ndarray) -> np.ndarray:
    """Quita la música (lo que cambia despacio o es común a las casillas) y
    normaliza cada casilla de forma robusta."""
    D = L - 0.5 * (np.roll(L, 1, 0) + np.roll(L, -1, 0))
    D -= D.mean(axis=1, keepdims=True)
    D /= np.median(np.abs(D), axis=0, keepdims=True) * 1.4826 + 1e-9
    return np.clip(D, -3, 3)


def _curvas(P, L_de, sub, desde, hasta, FC, n, K, modos, escalas):
    """Para el trozo P[desde:hasta) de la grabación: por cada modo y escala,
    la correlación normalizada (z) con los chips en cada desfase de la canción.
    Devuelve una lista de (z, número de tramas, fase, desplazamiento)."""
    res = []
    for modo in modos:
        for e in escalas:
            s = 1 + e
            if modo != "velocidad" and abs(e) < 1e-9:
                continue
            L = L_de(s if modo in ("velocidad", "tono") else 1.0)
            paso = sub / s if modo in ("velocidad", "tempo") else float(sub)
            for fase in range(sub):
                ini = desde + fase
                cuantas = int((min(hasta, len(L)) - 1 - ini) / paso)
                if cuantas < 20:
                    continue
                pos = ini + paso * np.arange(cuantas)
                i0 = np.floor(pos).astype(int)
                f = (pos - i0)[:, None]
                Lr = L[i0] * (1 - f) + L[np.minimum(i0 + 1, len(L) - 1)] * f
                D = _blanquear(Lr)
                corr = np.fft.irfft((FC * np.conj(np.fft.rfft(D, n, axis=0))).sum(axis=1), n)
                # desfases de -len(D) tramas (el trozo empieza antes que la
                # canción) a K (empieza a mitad de la canción)
                corr = np.concatenate([corr[n - len(D):], corr[:K]])
                res.append(((corr - corr.mean()) / (corr.std() + 1e-12), len(D), fase))
    return res


# Calibración de la detección por ventanas (marca/calibrar.py, en Actions:
# claves ajenas sobre música real). Sin la marca, la mejor cadena de nv
# ventanas suma unos nv·_VENT_MEDIA, con una desviación de raíz(nv)·_VENT_DESV;
# se pasa a la escala de la búsqueda global (media 5,8 y desviación 0,24 sin la
# marca), y así vale el mismo umbral.
_VENT_MEDIA, _VENT_DESV = 3.8552, 0.3441


def puntuacion(grabacion: np.ndarray, w, desfase_max: int = 0,
               muestras_cancion: int | None = None, escala_max: float = 0.04,
               ventanas: bool = True):
    """(z, desfase): z > UMBRAL indica que la marca de la clave `w` está presente.

    Dos búsquedas, y vale la mayor:
    - global: un solo desfase en toda la canción y una sola escala de tiempo
      (hasta ±escala_max), de velocidad (tiempo y frecuencias), de tempo
      (solo tiempo) o de tono (solo frecuencias);
    - por ventanas de unos 3 s, cada una con su propia escala (hasta ±6 %),
      unidas por programación dinámica: tienen que avanzar por la canción a un
      ritmo coherente. Así aguanta cambios de velocidad a trozos.

    El desfase (en muestras, con una resolución de unos H) es dónde empieza
    la canción en la grabación (negativo si la grabación empieza a mitad de la
    canción). Se busca en toda la canción (`muestras_cancion`; si no se sabe,
    la grabación más un minuto). `desfase_max` se ignora: se mantiene por
    compatibilidad."""
    sub = 4
    P = _espectro(grabacion, H // sub)
    if muestras_cancion is None:
        muestras_cancion = len(grabacion) + 60 * 44100
    K = muestras_cancion // H + 2
    C = chips(w, K)
    Cb = C - 0.5 * (np.roll(C, 1, 0) + np.roll(C, -1, 0))
    n = 1 << int(np.ceil(np.log2(len(P) / sub * 1.07 + K + 2)))
    FC = np.fft.rfft(Cb, n, axis=0)
    cache = {}

    def L_de(s):
        clave_s = round(s, 6)
        if clave_s not in cache:
            cache[clave_s] = _casillas(P, s)
        return cache[clave_s]

    mejor = (-1e9, 0)
    escalas = np.arange(-escala_max, escala_max + 1e-9, 0.0005)
    for z, nd, fase in _curvas(P, L_de, sub, 0, len(P), FC, n, K,
                               ("velocidad", "tempo", "tono"), escalas):
        i = int(np.argmax(z))
        if z[i] > mejor[0]:
            mejor = (float(z[i]), (nd - i) * H - fase * (H // sub) + N)
    if ventanas and _VENT_MEDIA is not None:
        S, nv, desfase = _por_ventanas(P, L_de, sub, FC, n, K)
        if S is not None:
            zv = 5.8 + 0.24 * (S - nv * _VENT_MEDIA) / (np.sqrt(nv) * _VENT_DESV)
            if zv > mejor[0]:
                mejor = (float(zv), desfase)
    return mejor


def _por_ventanas(P, L_de, sub, FC, n, K, tramas=128, margen=0.06):
    """Detección por ventanas de `tramas` tramas (unos 3 s): z de la mejor
    cadena de desfases: (suma de sus z, número de ventanas, desfase)."""
    V = tramas * sub
    nv = len(P) // V
    if nv < 3:
        return None, nv, 0
    M = int(tramas * (1 + margen)) + 2
    escalas = np.arange(-margen, margen + 1e-9, 0.005)
    curvas = []
    for v in range(nv):
        zw = np.full(M + K, -1e9)
        for z, nd, fase in _curvas(P, L_de, sub, v * V, (v + 1) * V, FC, n, K,
                                   ("velocidad", "tempo", "tono"), escalas):
            # z[j] es el desfase j - nd (tramas de la canción): índice j - nd + M
            ini = M - nd
            zw[max(ini, 0):ini + len(z)] = np.maximum(zw[max(ini, 0):ini + len(z)],
                                                      z[max(-ini, 0):])
        curvas.append(zw)
    lo, hi = int(tramas * (1 - margen)) - 1, int(np.ceil(tramas * (1 + margen))) + 1
    S = curvas[0]
    for v in range(1, nv):
        mejor_prev = np.full_like(S, -1e9)
        for d in range(lo, hi + 1):
            mejor_prev[d:] = np.maximum(mejor_prev[d:], S[:-d])
        S = curvas[v] + mejor_prev
    i = int(np.argmax(S))
    # el desfase aproximado: dónde empieza la canción respecto a la primera ventana
    return float(S[i]), nv, (M - (i - (nv - 1) * tramas)) * H + N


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
