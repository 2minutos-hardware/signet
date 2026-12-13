"""La tienda: quién es dueño de cada compra, recuperación y revocación de llaves
(SPEC 13.6). Internet solo hace falta en estos momentos; para reproducir,
emparejar, prestar o vender entre llaves, nunca.

- El dueño tiene una identidad T: una clave Ed25519 que sale de una semilla de
  32 bytes, que se apunta en papel como «frase de recuperación».
- La tienda apunta cada venta con su dueño (T) y la llave que compró (su ID y
  su K, para comprobar los registros de transferencia que firme).
- Cuando una llave vende a otra, firma un registro con su K; el comprador lo
  lleva a la tienda y la compra pasa a ser suya. Así, quien vendió no puede
  recuperarla después diciendo que perdió su llave.
- Recuperar: con la frase, el dueño prueba que es T; la tienda le vende otra
  vez, a la llave nueva, lo que sigue siendo suyo, y publica la revocación de
  la llave vieja, firmada.
- Las revocaciones forman una lista con versión (SGD1), firmada con la clave
  RSA de la tienda (revocaciones.pem) que llevan compilada los módulos. Viaja
  con cada compra, y las reglas de la compra exigen esa versión: quien compra
  algo nuevo tiene que darle la lista a su módulo, que no acepta luego una más
  vieja.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, utils

from . import formato

ALFABETO = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"     # base32 de Crockford


class ErrorTienda(Exception):
    pass


# -- La identidad del dueño y su frase -------------------------------------------
def frase_de_semilla(semilla: bytes) -> str:
    """32 bytes -> 52 caracteres base32 y 1 de control, en grupos de 4."""
    n = int.from_bytes(semilla, "big")
    c = "".join(ALFABETO[(n >> (5 * i)) & 31] for i in range(51, -1, -1))
    c += ALFABETO[hashlib.sha256(semilla).digest()[0] & 31]
    return "-".join(c[i:i + 4] for i in range(0, len(c), 4))


def semilla_de_frase(frase: str) -> bytes:
    c = frase.upper().replace("-", "").replace(" ", "").replace("O", "0") \
        .replace("I", "1").replace("L", "1")
    if len(c) != 53 or any(x not in ALFABETO for x in c):
        raise ErrorTienda("la frase de recuperación no tiene el formato esperado")
    n = 0
    for x in c[:52]:
        n = n << 5 | ALFABETO.index(x)
    if n >> 256:
        raise ErrorTienda("la frase de recuperación no es válida")
    semilla = n.to_bytes(32, "big")
    if ALFABETO[hashlib.sha256(semilla).digest()[0] & 31] != c[52]:
        raise ErrorTienda("la frase de recuperación tiene un error (no cuadra el control)")
    return semilla


def identidad(semilla: bytes) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(semilla)


def publica_hex(clave) -> str:
    return clave.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw).hex()


def crear_dueno(dir_dueno: str) -> str:
    os.makedirs(dir_dueno, exist_ok=True)
    semilla = os.urandom(32)
    frase = frase_de_semilla(semilla)
    with open(os.path.join(dir_dueno, "dueno.json"), "w") as f:
        json.dump({"T": publica_hex(identidad(semilla))}, f)
    # Solo para la demostración: en la vida real la frase va en papel, no en disco.
    with open(os.path.join(dir_dueno, "frase.txt"), "w") as f:
        f.write(frase + "\n")
    return frase


def leer_dueno(dir_dueno: str) -> str:
    with open(os.path.join(dir_dueno, "dueno.json")) as f:
        return json.load(f)["T"]


# -- El registro de la tienda -----------------------------------------------------
def _ruta(dir_tienda, nombre):
    return os.path.join(dir_tienda, nombre)


def cargar_ventas(dir_tienda):
    try:
        with open(_ruta(dir_tienda, "ventas.json")) as f:
            return json.load(f)
    except FileNotFoundError:
        return []


def guardar_ventas(dir_tienda, ventas):
    with open(_ruta(dir_tienda, "ventas.json"), "w") as f:
        json.dump(ventas, f, indent=1, ensure_ascii=False)


def id_compra(licencia: bytes) -> str:
    """Como el módulo: los primeros 16 bytes de SHA-256 de la licencia."""
    return hashlib.sha256(licencia).digest()[:16].hex()


def apuntar_venta(dir_tienda, licencia: bytes, master: str, titulo: str, dueno: str,
                  dispositivo: str, k_pub: bytes):
    ventas = cargar_ventas(dir_tienda)
    ventas.append({"compra": id_compra(licencia), "master": os.path.abspath(master),
                   "titulo": titulo, "dueno": dueno, "dispositivo": dispositivo,
                   "k_pub": base64.b64encode(k_pub).decode(), "estado": "suya"})
    guardar_ventas(dir_tienda, ventas)


# -- Registros de transferencia (SGT1, firmados por la K de la llave) -----------------
def leer_registro(b: bytes) -> dict:
    if len(b) != 312 or b[:4] != b"SGT1":
        raise ErrorTienda("no es un registro de transferencia")
    return {"compra": b[4:20].hex(), "de": b[20:28].hex(), "a": b[28:36].hex(),
            "contador": struct.unpack(">Q", b[36:44])[0], "tipo": b[44],
            "duracion": struct.unpack(">Q", b[48:56])[0], "firma": b[56:312],
            "mensaje": b"signet-transferencia" + b[4:56]}


def _verificar_k(k_pub: bytes, mensaje: bytes, firma: bytes):
    pub = serialization.load_pem_public_key(formato.publica_pem_de_tpm(k_pub))
    resumen = hashlib.sha256(mensaje).digest()
    try:
        pub.verify(firma, resumen, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    except InvalidSignature:
        raise ErrorTienda("la firma del registro no es de la llave que tenía la compra")


def registrar_transferencia(dir_tienda, registro: bytes, licencia_nueva: bytes,
                            dueno_nuevo: str, k_nueva: bytes) -> str:
    r = leer_registro(registro)
    ventas = cargar_ventas(dir_tienda)
    v = next((x for x in ventas if x["compra"] == r["compra"] and x["estado"] != "vendida"), None)
    if v is None:
        raise ErrorTienda("esa compra no está en la tienda (o ya se vendió)")
    if v["dispositivo"] != r["de"]:
        raise ErrorTienda("el registro no es de la llave que tiene la compra")
    _verificar_k(base64.b64decode(v["k_pub"]), r["mensaje"], r["firma"])
    if r["tipo"] != 1:
        v["estado"] = "prestada"
        guardar_ventas(dir_tienda, ventas)
        return f"«{v['titulo']}» prestada (sigue siendo de su dueño)"
    v["estado"] = "vendida"
    ventas.append({**v, "compra": id_compra(licencia_nueva), "dueno": dueno_nuevo,
                   "dispositivo": r["a"], "k_pub": base64.b64encode(k_nueva).decode(),
                   "estado": "suya", "de_segunda_mano": r["compra"]})
    guardar_ventas(dir_tienda, ventas)
    return f"«{v['titulo']}» pasa a su nuevo dueño"


# -- Recuperación y revocación ----------------------------------------------------------
def _probar_identidad(frase: str, ventas) -> tuple:
    """El dueño prueba que es T firmando un reto con la clave de su frase."""
    t = identidad(semilla_de_frase(frase))
    reto = os.urandom(32)
    firma = t.sign(reto)
    pub = publica_hex(t)
    ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(firma, reto)
    if not any(v["dueno"] == pub for v in ventas):
        raise ErrorTienda("esa frase no es de ningún dueño de esta tienda")
    return t, pub


def revocar(dir_tienda, clave_tienda, dueno: str, dispositivos, motivo: str):
    """Revocación de llaves, firmada por la tienda; viaja con compras y
    actualizaciones, como las listas de revocación del Blu-ray."""
    try:
        with open(_ruta(dir_tienda, "revocaciones.json")) as f:
            lista = json.load(f)
    except FileNotFoundError:
        lista = []
    r = {"dispositivos": sorted(dispositivos), "dueno": dueno, "motivo": motivo,
         "fecha": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    datos = json.dumps(r, sort_keys=True).encode()
    r["firma"] = base64.b64encode(clave_tienda.sign(datos)).decode()
    lista.append(r)
    with open(_ruta(dir_tienda, "revocaciones.json"), "w") as f:
        json.dump(lista, f, indent=1)
    _rehacer_lista(dir_tienda, lista)
    return r


# -- Clave de marca de cada dispositivo (SPEC 6.4) -------------------------------
ETIQUETA_MARCA = b"signet-marca\0"


def _secreto_marca(dir_tienda) -> bytes:
    """El secreto de marca de la tienda (32 bytes, marca.key), que se crea la
    primera vez. Con él se sacan las claves de marca de todos los dispositivos."""
    ruta = _ruta(dir_tienda, "marca.key")
    if not os.path.exists(ruta):
        fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(os.urandom(32))
    with open(ruta, "rb") as f:
        return f.read()


def clave_marca(dir_tienda, id_disp: str) -> bytes:
    """W = HMAC-SHA256(secreto de marca, "signet-marca" || ID): la clave de
    marca del dispositivo. Solo la tienda puede calcularla."""
    return hmac.new(_secreto_marca(dir_tienda), b"signet-marca" + id_disp.encode(),
                    hashlib.sha256).digest()


def entrega_marca(dir_tienda, publica_pem: bytes) -> bytes:
    """W cifrada para la clave D del dispositivo (RSA-OAEP, etiqueta
    "signet-marca"): solo su TPM o su TEE la abren. Se puede dar a quien la
    pida, porque no le sirve a nadie más."""
    return formato.envolver_clave(clave_marca(dir_tienda, formato.id_dispositivo(publica_pem)),
                                  publica_pem, ETIQUETA_MARCA)


def clave_revocaciones(dir_tienda):
    """La clave RSA-2048 con la que la tienda firma las listas de revocaciones."""
    with open(_ruta(dir_tienda, "revocaciones.pem"), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def lista_binaria(ids, version: int, clave) -> bytes:
    """SGD1: versión, n, IDs (8 bytes, en orden) y la firma de la tienda sobre
    "signet-revocaciones" || SHA-256(versión || n || IDs)."""
    cuerpo = struct.pack(">II", version, len(ids)) + b"".join(sorted(set(ids)))
    if len(set(ids)) != len(ids):
        raise ErrorTienda("IDs repetidos")
    mensaje = b"signet-revocaciones" + hashlib.sha256(cuerpo).digest()
    return b"SGD1" + cuerpo + clave.sign(mensaje, padding.PKCS1v15(), hashes.SHA256())


def leer_lista(b: bytes, publica) -> tuple:
    """(versión, [IDs en hex]) de una lista SGD1 con la firma comprobada."""
    if b[:4] != b"SGD1" or len(b) < 12 + 256:
        raise ErrorTienda("no es una lista de revocaciones")
    version, n = struct.unpack(">II", b[4:12])
    if len(b) != 12 + 8 * n + 256:
        raise ErrorTienda("lista de revocaciones mal formada")
    mensaje = b"signet-revocaciones" + hashlib.sha256(b[4:12 + 8 * n]).digest()
    publica.verify(b[12 + 8 * n:], mensaje, padding.PKCS1v15(), hashes.SHA256())
    return version, [b[12 + 8 * i:20 + 8 * i].hex() for i in range(n)]


def lista_actual(dir_tienda) -> bytes | None:
    """La lista de revocaciones vigente (lista.sgl), o None si no hay ninguna."""
    try:
        with open(_ruta(dir_tienda, "lista.sgl"), "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def _rehacer_lista(dir_tienda, entradas):
    """Una versión nueva de la lista con todos los dispositivos revocados."""
    ids = sorted({bytes.fromhex(d) for r in entradas for d in r["dispositivos"]})
    b = lista_binaria(ids, len(entradas), clave_revocaciones(dir_tienda))
    with open(_ruta(dir_tienda, "lista.sgl"), "wb") as f:
        f.write(b)
    return b


def comprobar_revocaciones(dir_tienda, publica_tienda) -> list:
    with open(_ruta(dir_tienda, "revocaciones.json")) as f:
        lista = json.load(f)
    for r in lista:
        datos = json.dumps({k: v for k, v in r.items() if k != "firma"}, sort_keys=True).encode()
        publica_tienda.verify(base64.b64decode(r["firma"]), datos)
    return lista


def llaves_de(ventas, dueno):
    return sorted({v["dispositivo"] for v in ventas if v["dueno"] == dueno and v["estado"] == "suya"})


def para_recuperar(dir_tienda, frase):
    """Lo que sigue siendo del dueño de la frase (lo vendido no vuelve)."""
    ventas = cargar_ventas(dir_tienda)
    _, pub = _probar_identidad(frase, ventas)
    suyas = [v for v in ventas if v["dueno"] == pub and v["estado"] in ("suya", "prestada")]
    vendidas = [v for v in ventas if v["dueno"] == pub and v["estado"] == "vendida"]
    return pub, suyas, vendidas
