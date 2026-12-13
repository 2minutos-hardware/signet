#!/usr/bin/env python3
"""Prueba signet/reserva.py contra un servidor de sonido simulado.

En un bus de sesión propio (dbus-run-session), un «WirePlumber» falso tiene la
reserva de la tarjeta 2 y se comporta como el de verdad (scripts/monitors/
alsa.lua y reserve-device.c de WirePlumber 0.5): si se la piden con una
prioridad mayor, la suelta; si otro la tiene, le pide que la devuelva; y en
cuanto queda libre, la vuelve a coger. Se comprueba que la reserva de Signet
la consigue, que contesta que no mientras la tiene (si no contesta, el
WirePlumber de verdad deja de intentarlo y el escritorio se queda sin
sonido), y que al terminar el servidor la recupera.

    dbus-run-session -- python3 n2/pruebas/prueba_reserva.py
"""
import os
import subprocess
import sys
import time

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(AQUI)))

SERVIDOR = r'''
import sys, threading
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib
sys.path.insert(0, sys.argv[1])
from signet.reserva import XML, INTERFAZ
N = "org.freedesktop.ReserveDevice1.Audio2"
R = "/org/freedesktop/ReserveDevice1/Audio2"
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
bucle = GLib.MainLoop()
def dbus(m, args, tipo=None):
    return bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                         m, args, tipo, Gio.DBusCallFlags.NONE, 2000, None).unpack()
def coger():
    r = dbus("RequestName", GLib.Variant("(su)", (N, 1 | 4)))[0]   # ALLOW_REPLACEMENT | DO_NOT_QUEUE
    print("cogida" if r == 1 else "ocupada", flush=True)
    if r != 1:          # como WirePlumber: le pide al dueño que la devuelva
        def hecho(b, res):
            try:
                print("devolver:", b.call_finish(res).unpack()[0], flush=True)
            except GLib.Error as e:
                print("devolver: sin respuesta", flush=True)
        bus.call(N, R, INTERFAZ, "RequestRelease", GLib.Variant("(i)", (-20,)), None,
                 Gio.DBusCallFlags.NONE, 10000, None, hecho)
def metodo(c, remite, ruta, i, m, args, inv):
    if m == "RequestRelease":
        suelta = args.unpack()[0] > -20
        inv.return_value(GLib.Variant("(b)", (suelta,)))
        if suelta:
            dbus("ReleaseName", GLib.Variant("(s)", (N,)))
            print("soltada", flush=True)
def propiedad(c, remite, ruta, i, p):
    return {"ApplicationName": GLib.Variant("s", "WirePlumber"),
            "Priority": GLib.Variant("i", -20),
            "ApplicationDeviceName": GLib.Variant("s", "hw:2")}.get(p)
bus.register_object(R, Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0], metodo, propiedad, None)
def cambio(c, remite, ruta, i, senal, args):
    nombre, viejo, nuevo = args.unpack()
    # Libre: la coge. Y si otro se la quita (puede pasar si la había vuelto a
    # coger en el instante en que quedó libre), le pide que se la devuelva.
    if nombre == N and (not nuevo or (viejo == bus.get_unique_name() and nuevo != viejo)):
        coger()
bus.signal_subscribe("org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
                     "/org/freedesktop/DBus", N, Gio.DBusSignalFlags.NONE, cambio)
coger()
bucle.run()
'''


def main():
    from signet.reserva import Reserva
    srv = subprocess.Popen([sys.executable, "-c", SERVIDOR, os.path.dirname(os.path.dirname(AQUI))],
                           stdout=subprocess.PIPE, text=True)
    lineas = []
    # Un hilo lee las líneas del servidor y las deja en una cola. (Con select
    # sobre el archivo, cuando llegaban dos líneas juntas la segunda se quedaba
    # en el búfer de Python, select ya no la veía y la prueba fallaba a veces.)
    import queue
    import threading
    cola = queue.Queue()
    threading.Thread(target=lambda: [cola.put(l.strip()) for l in srv.stdout],
                     daemon=True).start()

    def leer_hasta(texto, segundos=15):
        fin = time.monotonic() + segundos
        while (queda := fin - time.monotonic()) > 0:
            try:
                lineas.append(cola.get(timeout=queda))
            except queue.Empty:
                break
            if lineas[-1].startswith(texto):
                return lineas[-1]
        return None

    fallos = 0

    def ok(c, t):
        nonlocal fallos
        print(f"  {'✓' if c else '‼'} {t}")
        fallos += not c

    ok(leer_hasta("cogida"), "el servidor de sonido (simulado) tiene la tarjeta 2")
    with Reserva(2) as r:
        ok(r.tenia == "WirePlumber" and leer_hasta("soltada"),
           f"la reserva de Signet se la pide y la suelta ({r.tenia})")
        ok(leer_hasta("devolver") == "devolver: False",
           "mientras suena, Signet le contesta que no se la devuelve")
    ok(leer_hasta("cogida"), "al terminar, el servidor la vuelve a coger")
    srv.terminate()
    if fallos:
        print("  lo que dijo el servidor simulado:", lineas)
    sys.exit(1 if fallos else 0)


if __name__ == "__main__":
    main()
