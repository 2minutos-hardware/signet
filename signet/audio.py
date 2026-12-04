"""Lectura/escritura de WAV de 16 bits y una canción de prueba sintética."""
import wave

import numpy as np


def leer_wav(ruta: str):
    with wave.open(ruta, "rb") as w:
        if w.getsampwidth() != 2:
            raise ValueError("solo se admiten WAV PCM de 16 bits")
        fr, canales = w.getframerate(), w.getnchannels()
        datos = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2")
    return datos.reshape(-1, canales).astype(np.float64) / 32768.0, fr


def a_pcm(audio: np.ndarray) -> bytes:
    return (np.clip(audio, -1, 1) * 32767).round().astype("<i2").tobytes()


def de_pcm(pcm: bytes, canales: int) -> np.ndarray:
    return np.frombuffer(pcm, dtype="<i2").reshape(-1, canales).astype(np.float64) / 32768.0


def escribir_wav(ruta: str, audio: np.ndarray, frecuencia: int):
    with wave.open(ruta, "wb") as w:
        w.setnchannels(audio.shape[1])
        w.setsampwidth(2)
        w.setframerate(frecuencia)
        w.writeframes(a_pcm(audio))


def cancion_demo(segundos: float = 12.0, fr: int = 44100) -> np.ndarray:
    """Una pequeña progresión de acordes con melodía y percusión, en estéreo.

    Los acordes y la melodía llevan armónicos y hay un charles y una caja
    suaves: como en la música real, hay energía entre 0,5 y 6 kHz, que es
    donde va la marca de agua (con tonos puros casi no habría)."""
    t_total = int(segundos * fr)
    audio = np.zeros((t_total, 2))
    acordes = [(220.0, 277.18, 329.63), (196.0, 246.94, 293.66),
               (174.61, 220.0, 261.63), (196.0, 246.94, 329.63)]
    melodia = [659.25, 587.33, 523.25, 587.33, 659.25, 659.25, 659.25, 0,
               587.33, 587.33, 587.33, 0, 659.25, 783.99, 783.99, 0]
    dur_acorde = t_total // len(acordes)
    for i, notas in enumerate(acordes):
        t = np.arange(dur_acorde) / fr
        env = np.minimum(1, t * 8) * np.exp(-t * 0.6)
        s = sum(sum(np.sin(2 * np.pi * f * h * t) / h ** 1.3 for h in range(1, 13)
                    if f * h < fr / 2) for f in notas)
        seg = 0.12 * env * s
        audio[i * dur_acorde:(i + 1) * dur_acorde, 0] += seg
        audio[i * dur_acorde:(i + 1) * dur_acorde, 1] += seg * 0.8
    dur_nota = t_total // len(melodia)
    for i, f in enumerate(melodia):
        if not f:
            continue
        t = np.arange(dur_nota) / fr
        env = np.minimum(1, t * 30) * np.exp(-t * 3)
        s = 0.18 * env * sum(np.sin(2 * np.pi * f * h * t) / h ** 1.5 for h in range(1, 9))
        audio[i * dur_nota:(i + 1) * dur_nota, 0] += s * 0.7
        audio[i * dur_nota:(i + 1) * dur_nota, 1] += s
    # percusión: charles en cada corchea y caja en los tiempos 2 y 4
    rng = np.random.default_rng(1)
    corchea = fr * 60 // 120 // 2
    for i in range(t_total // corchea):
        caja = i % 4 == 2
        n = min(int(fr * (0.15 if caja else 0.05)), t_total - i * corchea)
        t = np.arange(n) / fr
        ruido = rng.normal(0, 1, n)
        if not caja:                                  # charles: solo agudos
            ruido = np.diff(ruido, prepend=0)
        golpe = 0.05 * ruido * np.exp(-t * (25 if caja else 60))
        audio[i * corchea:i * corchea + n] += golpe[:, None] * (0.9, 1.0)
    # reverberación de sala (ruido con caída exponencial de ~0,8 s), distinta
    # en cada canal: rellena el espectro como en una grabación de verdad
    n = int(0.8 * fr)
    for c in range(2):
        ir = rng.normal(0, 1, n) * np.exp(-np.arange(n) / fr * 7)
        ir *= 0.6 / np.sqrt(np.sum(ir ** 2))
        cola = np.fft.irfft(np.fft.rfft(audio[:, c], 2 * t_total) *
                            np.fft.rfft(ir, 2 * t_total), 2 * t_total)[:t_total]
        audio[:, c] += cola
    return np.clip(audio, -1, 1)
