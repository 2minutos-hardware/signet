"""Cliente de /dev/signet (el módulo de kernel N2, n2/modulo).

Replica con ctypes las estructuras de n2/modulo/signet_uapi.h. Nada de lo que
pasa por aquí es secreto: los blobs van cifrados por el TPM, el reproductor
solo envía el archivo cifrado y el módulo devuelve como mucho un estado.
"""
import ctypes
import fcntl
import os

DISPOSITIVO = "/dev/signet"
NOMBRES_NIVEL = {0: "N3", 1: "N2", 2: "N1"}


class _Blob(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_uint64), ("len", ctypes.c_uint32),
                ("cap", ctypes.c_uint32)]


class _Estado(ctypes.Structure):
    _fields_ = [("nivel", ctypes.c_uint32), ("secreto_cargado", ctypes.c_uint32),
                ("cerrado", ctypes.c_uint32), ("sonando", ctypes.c_uint32),
                ("version", ctypes.c_uint32), ("medidas_incompletas", ctypes.c_uint32),
                ("id", ctypes.c_char * 24), ("motivo", ctypes.c_char * 160)]


BLOBS = ("d_pub", "d_priv", "k_pub", "k_priv", "o_pub", "o_priv",
         "d_crea", "d_ticket", "k_crea", "k_ticket")


class _Aprovisionar(ctypes.Structure):
    _fields_ = [(n, _Blob) for n in BLOBS]


class _Cargar(ctypes.Structure):
    _fields_ = [("k_pub", _Blob), ("k_priv", _Blob), ("o_pub", _Blob), ("o_priv", _Blob),
                ("local", _Blob)]


class _Convertir(ctypes.Structure):
    _fields_ = [("k_pub", _Blob), ("k_priv", _Blob), ("aprobacion", _Blob), ("local", _Blob)]


class _Revocar(ctypes.Structure):
    _fields_ = [("revocacion", _Blob)]


class _Abrir(ctypes.Structure):
    _fields_ = [("d_pub", _Blob), ("d_priv", _Blob), ("licencia", _Blob),
                ("reglas", _Blob), ("marca", _Blob), ("tarjeta", ctypes.c_uint32),
                ("dispositivo", ctypes.c_uint32), ("bt_fd", ctypes.c_int32),
                ("bt_mtu", ctypes.c_uint16), ("bt_bitpool", ctypes.c_uint8),
                ("relleno", ctypes.c_uint8)]


def _ioc(direccion, nr, tipo):
    tam = ctypes.sizeof(tipo) if tipo else 0
    return (direccion << 30) | (tam << 16) | (ord("S") << 8) | nr


_ESCRIBE, _LEE = 1, 2
IOC_ESTADO = _ioc(_LEE, 1, _Estado)
IOC_APROVISIONAR = _ioc(_LEE | _ESCRIBE, 2, _Aprovisionar)
IOC_CARGAR = _ioc(_ESCRIBE, 3, _Cargar)
IOC_CERRAR = _ioc(0, 4, None)
IOC_ABRIR = _ioc(_ESCRIBE, 5, _Abrir)
IOC_ENTRAR = _ioc(0, 6, None)
IOC_CONVERTIR = _ioc(_LEE | _ESCRIBE, 7, _Convertir)
IOC_REVOCAR = _ioc(_ESCRIBE, 8, _Revocar)
IOC_REVOCACIONES = _ioc(_ESCRIBE, 23, _Blob)


class ErrorModulo(Exception):
    pass


class Modulo:
    def __init__(self, ruta=DISPOSITIVO):
        try:
            self.fd = os.open(ruta, os.O_RDWR)
        except FileNotFoundError:
            raise ErrorModulo(f"no existe {ruta}: ¿está cargado signet.ko?")
        self._vivos = []   # búferes que deben seguir vivos durante el ioctl

    def cerrar_descriptor(self):
        os.close(self.fd)

    def _blob(self, datos: bytes = b"", cap: int = 0) -> _Blob:
        buf = ctypes.create_string_buffer(datos, max(len(datos), cap, 1))
        self._vivos.append(buf)
        return _Blob(ctypes.addressof(buf), len(datos), max(len(datos), cap))

    def _ioctl(self, orden, arg=None):
        try:
            if arg is None:
                fcntl.ioctl(self.fd, orden)
            else:
                fcntl.ioctl(self.fd, orden, arg, True)
        except OSError as e:
            raise ErrorModulo(self.estado()["motivo"] or os.strerror(e.errno)) from None
        finally:
            self._vivos.clear()

    def estado(self) -> dict:
        e = _Estado()
        fcntl.ioctl(self.fd, IOC_ESTADO, e, True)
        return {"nivel": NOMBRES_NIVEL.get(e.nivel, "?"),
                "secreto_cargado": bool(e.secreto_cargado),
                "cerrado": bool(e.cerrado), "sonando": bool(e.sonando),
                "version": e.version,
                "id": e.id.decode(), "motivo": e.motivo.decode()}

    def aprovisionar(self) -> dict:
        a = _Aprovisionar(*(self._blob(cap=1024) for _ in BLOBS))
        vivos = list(self._vivos)
        self._ioctl(IOC_APROVISIONAR, a)
        return {n: ctypes.string_at(getattr(a, n).ptr, getattr(a, n).len)
                for n, _ in zip(BLOBS, vivos)}

    def entrar_fase(self):
        self._ioctl(IOC_ENTRAR)

    def cargar(self, blobs: dict, local: bytes):
        self._ioctl(IOC_CARGAR, _Cargar(self._blob(blobs["k_pub"]), self._blob(blobs["k_priv"]),
                                        self._blob(blobs["o_pub"]), self._blob(blobs["o_priv"]),
                                        self._blob(local)))

    def convertir(self, blobs: dict, aprobacion: bytes) -> bytes:
        c = _Convertir(self._blob(blobs["k_pub"]), self._blob(blobs["k_priv"]),
                       self._blob(aprobacion), self._blob(cap=300))
        salida = self._vivos[-1]
        self._ioctl(IOC_CONVERTIR, c)
        return ctypes.string_at(ctypes.addressof(salida), c.local.len)

    def revocar(self, revocacion: bytes):
        self._ioctl(IOC_REVOCAR, _Revocar(self._blob(revocacion)))

    def cargar_revocaciones(self, lista: bytes):
        """La lista de revocaciones de la tienda (SGD1), que viene con las compras."""
        self._ioctl(IOC_REVOCACIONES, self._blob(lista))

    def cerrar_fase(self):
        self._ioctl(IOC_CERRAR)

    def abrir(self, d_pub, d_priv, licencia, reglas, tarjeta=0, dispositivo=0,
              bt_fd=-1, bt_mtu=0, bt_bitpool=0, marca=b""):
        """Con bt_fd (un canal L2CAP conectado), suena por Bluetooth: el módulo
        codifica SBC y envía él los paquetes A2DP."""
        a = _Abrir(self._blob(d_pub), self._blob(d_priv), self._blob(licencia),
                   self._blob(reglas), self._blob(marca), tarjeta, dispositivo, bt_fd,
                   bt_mtu, bt_bitpool, 0)
        self._ioctl(IOC_ABRIR, a)

    def escribir_trama(self, trama: bytes):
        try:
            os.write(self.fd, trama)
        except OSError as e:
            raise ErrorModulo(self.estado()["motivo"] or os.strerror(e.errno)) from None



def leer_blobs(dir_disp: str) -> dict:
    """Los blobs del dispositivo (d, k, o), tal como los dejó el aprovisionamiento."""
    datos = {}
    for n in BLOBS:
        with open(os.path.join(dir_disp, n.replace("_", ".")), "rb") as f:
            datos[n] = f.read()
    return datos
