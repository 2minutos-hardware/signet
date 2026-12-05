"""Pedirle la tarjeta de sonido al servidor de sonido del escritorio.

En un escritorio, PipeWire (o PulseAudio) tiene abiertas las salidas de ALSA,
y signet.ko, que escribe directamente en ALSA dentro del kernel, recibiría
«ocupado». Se usa el protocolo estándar de reserva de dispositivos de audio
por D-Bus (org.freedesktop.ReserveDevice1, el mismo que usa JACK): el
reproductor pide «AudioN» (N = número de tarjeta), quien la tiene la suelta,
y al terminar se devuelve. Sin bus de sesión (por ejemplo, en la VM), o si
nadie tiene la tarjeta reservada, no hace nada.

    with Reserva(0):
        ... abrir la canción con el módulo y reproducirla ...
"""
NOMBRE = "org.freedesktop.ReserveDevice1.Audio%d"
RUTA = "/org/freedesktop/ReserveDevice1/Audio%d"
INTERFAZ = "org.freedesktop.ReserveDevice1"
XML = f"""<node><interface name="{INTERFAZ}">
  <method name="RequestRelease"><arg name="priority" type="i" direction="in"/>
    <arg name="result" type="b" direction="out"/></method>
  <property name="Priority" type="i" access="read"/>
  <property name="ApplicationName" type="s" access="read"/>
  <property name="ApplicationDeviceName" type="s" access="read"/>
</interface></node>"""
PRIORIDAD = 2 ** 30         # por encima de la de PipeWire y PulseAudio (0)


class ErrorReserva(Exception):
    pass


class Reserva:
    def __init__(self, tarjeta: int, aplicacion: str = "Signet N2"):
        self.tarjeta = tarjeta
        self.aplicacion = aplicacion
        self.bus = None
        self.registro = None
        self.tenia = None           # quién la tenía (para el mensaje)
        self.bucle = None

    def __enter__(self):
        if self.tarjeta < 0:            # no hay tarjeta (por ejemplo, Bluetooth)
            return self
        try:
            import gi
            gi.require_version("Gio", "2.0")
            from gi.repository import Gio, GLib
        except (ImportError, ValueError):
            return self
        self.Gio, self.GLib = Gio, GLib
        try:
            self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except GLib.Error:
            self.bus = None           # sin sesión gráfica: nadie la tiene reservada
            return self
        nombre = NOMBRE % self.tarjeta
        dueno = self._llamar("org.freedesktop.DBus", "/org/freedesktop/DBus",
                             "org.freedesktop.DBus", "NameHasOwner",
                             GLib.Variant("(s)", (nombre,)))
        # Nuestro objeto, por si otro nos pide que la soltemos: se atiende en
        # un hilo propio, para contestar (que no) aunque estemos reproduciendo.
        # Si no se contesta, WirePlumber da la petición por fallida y ya no
        # vuelve a coger la tarjeta cuando la devolvemos.
        self._atender()
        if dueno and dueno[0]:
            self.tenia = self._propiedad_de(nombre, "ApplicationName") or "otro programa"
            suelta = self._llamar(nombre, RUTA % self.tarjeta, INTERFAZ, "RequestRelease",
                                  GLib.Variant("(i)", (PRIORIDAD,)))
            if not suelta or not suelta[0]:
                self.__exit__()
                raise ErrorReserva(f"{self.tenia} no suelta la tarjeta {self.tarjeta}")
        # DO_NOT_QUEUE (4), y REPLACE_EXISTING (2) si había dueño y nos la cede.
        r = self._llamar("org.freedesktop.DBus", "/org/freedesktop/DBus",
                         "org.freedesktop.DBus", "RequestName",
                         GLib.Variant("(su)", (nombre, 4 | (2 if self.tenia else 0))))
        if not r or r[0] not in (1, 4):     # PRIMARY_OWNER o ALREADY_OWNER
            self.__exit__()
            raise ErrorReserva(f"no se ha podido reservar la tarjeta {self.tarjeta}")
        self._esperar_a_que_la_cierre()
        return self

    def __exit__(self, *_):
        if self.bus:
            self._llamar("org.freedesktop.DBus", "/org/freedesktop/DBus",
                         "org.freedesktop.DBus", "ReleaseName",
                         self.GLib.Variant("(s)", (NOMBRE % self.tarjeta,)))
            if self.registro:
                self.bus.unregister_object(self.registro)
                self.registro = None
            self.bus.flush_sync(None)
            if self.bucle:
                self.bucle.quit()
                self.hilo.join(2)
                self.bucle = None
        return False

    def _atender(self):
        import threading
        GLib, Gio = self.GLib, self.Gio
        ctx = GLib.MainContext.new()
        self.bucle = GLib.MainLoop.new(ctx, False)
        listo = threading.Event()
        info = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]

        def hilo():
            ctx.push_thread_default()
            self.registro = self.bus.register_object(
                RUTA % self.tarjeta, info, self._metodo, self._propiedad, None)
            listo.set()
            self.bucle.run()
            ctx.pop_thread_default()

        self.hilo = threading.Thread(target=hilo, daemon=True)
        self.hilo.start()
        listo.wait()

    # -- D-Bus ------------------------------------------------------------------
    def _llamar(self, destino, ruta, interfaz, metodo, args):
        try:
            return self.bus.call_sync(destino, ruta, interfaz, metodo, args, None,
                                      self.Gio.DBusCallFlags.NONE, 5000, None).unpack()
        except self.GLib.Error:
            return None

    def _propiedad_de(self, destino, prop):
        r = self._llamar(destino, RUTA % self.tarjeta, "org.freedesktop.DBus.Properties",
                         "Get", self.GLib.Variant("(ss)", (INTERFAZ, prop)))
        return r[0] if r else None

    def _metodo(self, _con, _remite, _ruta, _interfaz, metodo, _args, invocacion):
        if metodo == "RequestRelease":
            invocacion.return_value(self.GLib.Variant("(b)", (False,)))   # mientras suena, no

    def _propiedad(self, _con, _remite, _ruta, _interfaz, prop):
        return {"Priority": self.GLib.Variant("i", PRIORIDAD),
                "ApplicationName": self.GLib.Variant("s", self.aplicacion),
                "ApplicationDeviceName": self.GLib.Variant("s", f"hw:{self.tarjeta}")}.get(prop)

    def _esperar_a_que_la_cierre(self, segundos: float = 3.0):
        """El servidor de sonido cierra la tarjeta poco después de soltarla."""
        import glob
        import time
        fin = time.monotonic() + segundos
        estados = glob.glob(f"/proc/asound/card{self.tarjeta}/pcm*p/sub*/status")
        while time.monotonic() < fin:
            if all(open(e).read().startswith("closed") for e in estados):
                return
            time.sleep(0.05)
