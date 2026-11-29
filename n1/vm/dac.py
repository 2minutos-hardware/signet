#!/usr/bin/env python3
"""El «DAC»: saca el audio de la UART segura de la VM ARM y lo escribe en WAV.

    n1/vm/dac.py [uart_segura.log] [salida.wav]

En un SoC real esto sería la interfaz de audio (I2S/SAI) asignada al mundo
seguro y el conversor que la sigue; aquí es la UART que solo ve el mundo
seguro. Lo que sale es lo que se oiría por los altavoces.
"""
import base64
import os
import sys
import wave

VM = os.path.dirname(os.path.abspath(__file__))
PREFIJO = b"SIGNET-PCM:"


def main():
    entrada = sys.argv[1] if len(sys.argv) > 1 else os.path.join(VM, "compartido", "uart_segura.log")
    salida = sys.argv[2] if len(sys.argv) > 2 else os.path.join(VM, "compartido", "altavoces.wav")
    # Cada «SIGNET-DAC: INICIO» es una canción abierta en la TA. Se escribe la
    # primera que llega completa a «FIN» (los ataques abren otras que no).
    sesiones, actual = [], None
    for linea in open(entrada, "rb").read().split(b"\n"):
        linea = linea.strip()
        if b"SIGNET-DAC: INICIO" in linea:
            _, fr, canales, _idd = linea.split(b"SIGNET-DAC: ")[1].split()
            actual = {"fr": int(fr), "canales": int(canales), "pcm": bytearray(), "fin": False}
            sesiones.append(actual)
        elif b"SIGNET-DAC: FIN" in linea and actual:
            actual["fin"] = True
        elif linea.startswith(PREFIJO) and actual:
            actual["pcm"] += base64.b64decode(linea[len(PREFIJO):])
    completas = [s for s in sesiones if s["fin"]]
    if not completas:
        print("El DAC no ha recibido ninguna canción completa.")
        sys.exit(1)
    s = completas[0]
    fr, canales, pcm = s["fr"], s["canales"], s["pcm"]
    with wave.open(salida, "wb") as w:
        w.setnchannels(canales)
        w.setsampwidth(2)
        w.setframerate(fr)
        w.writeframes(bytes(pcm))
    print(f"DAC: {len(pcm) / (2 * canales * fr):.2f} s de audio a {fr} Hz -> {salida}")


if __name__ == "__main__":
    main()
