"""El archivo .signet: solo datos, nada ejecutable.

Estructura (prototipo v0.1):

    MAGIA            b"SIGNET\\x00\\x01"
    u32 + JSON       cabecera: audio, metadatos, reglas, licencia
    u32              número de tramas
    (u32 + bytes)*   tramas: nonce(12) + audio cifrado con AES-256-GCM
    u16 + bytes      firma Ed25519 de la discográfica sobre SHA-256 de todo lo anterior

La cabecera de cada trama (su índice) va en claro como dato autenticado, y el
audio va cifrado: es la idea de las "subsamples" de Common Encryption (CENC).
Con el códec FLAC, cada trama es una trama FLAC entera: su cabecera (hasta el
CRC-8) va en claro y autenticada, y el resto, cifrado (cifrado selectivo).
"""
import base64
import hashlib
import json
import os
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIA = b"SIGNET\x00\x01"
VERSION = "0.2"
NIVELES = {"N3": 0, "N2": 1, "N1": 2}


class ErrorFormato(Exception):
    pass


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


# -- tramas de audio ---------------------------------------------------------
def cifrar_tramas(pcm: bytes, bytes_por_trama: int, clave: bytes):
    aes = AESGCM(clave)
    tramas = []
    for i, ini in enumerate(range(0, len(pcm), bytes_por_trama)):
        nonce = os.urandom(12)
        aad = struct.pack(">I", i)
        tramas.append(nonce + aes.encrypt(nonce, pcm[ini:ini + bytes_por_trama], aad))
    return tramas


def descifrar_tramas(tramas, clave: bytes) -> bytes:
    aes = AESGCM(clave)
    partes = []
    for i, t in enumerate(tramas):
        partes.append(aes.decrypt(t[:12], t[12:], struct.pack(">I", i)))
    return b"".join(partes)


CODECS = ("pcm_s16le", "flac")
FLAC_MAX_BLOQUE = 4608      # el decodificador de N2/N1 (subconjunto «streamable»)


def cifrar_tramas_flac(tramas_flac, clave: bytes):
    """Tramas FLAC -> nonce(12) | h u8 | cabecera FLAC (h bytes, en claro) |
    resto de la trama cifrado | etiqueta(16). AAD: índice u32 || cabecera."""
    from .flac import tam_cabecera_trama
    aes = AESGCM(clave)
    tramas = []
    for i, t in enumerate(tramas_flac):
        h = tam_cabecera_trama(t)
        nonce = os.urandom(12)
        aad = struct.pack(">I", i) + t[:h]
        tramas.append(nonce + bytes([h]) + t[:h] + aes.encrypt(nonce, t[h:], aad))
    return tramas


def descifrar_tramas_flac(tramas, clave: bytes):
    """Lo contrario: devuelve las tramas FLAC completas, en claro."""
    aes = AESGCM(clave)
    salida = []
    for i, t in enumerate(tramas):
        h = t[12]
        cab = t[13:13 + h]
        if len(cab) != h or len(t) < 13 + h + 16:
            raise ErrorFormato(f"trama {i} demasiado corta")
        salida.append(cab + aes.decrypt(t[:12], t[13 + h:], struct.pack(">I", i) + cab))
    return salida


def descifrar_audio(cabecera: dict, tramas, clave: bytes):
    """Descifra (y, si es FLAC, decodifica) todo el audio: PCM de 16 bits,
    muestras x canales, como enteros. Para el reproductor N3."""
    import numpy as np
    a = cabecera["audio"]
    if a["codec"] == "pcm_s16le":
        pcm = descifrar_tramas(tramas, clave)
        return np.frombuffer(pcm, dtype="<i2").reshape(-1, a["canales"])
    if a["codec"] == "flac":
        from . import flac
        return flac.decodificar(descifrar_tramas_flac(tramas, clave), a["frecuencia"],
                                a["canales"], a["muestras_por_trama"], a["muestras"])
    raise ErrorFormato(f"códec desconocido: {a['codec']}")


# -- licencia: la clave de la canción en el "dialecto" del dispositivo -------
def id_dispositivo(publica_pem: bytes) -> str:
    pub = serialization.load_pem_public_key(publica_pem)
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def reglas_binarias(cabecera: dict, num_tramas: int) -> bytes:
    """Las reglas en el formato fijo de 24 bytes que entiende el módulo N2.

        "SGR1" | versión u8 | nivel mínimo u8 | indicadores u8 | canales u8 |
        frecuencia u32 | muestras por trama u32 | número de tramas u32 |
        versión mínima de la lista de revocaciones u32   (big-endian)

    Indicadores: bit 0 transferible, bit 1 Bluetooth, bit 2 códec FLAC (si no,
    PCM). El códec va en las reglas para que nadie pueda cambiarlo en la
    cabecera sin que deje de abrirse la licencia.

    Se derivan siempre de la cabecera, así que no hace falta guardarlas: si
    alguien cambia la cabecera, cambia la etiqueta y el TPM no abre la licencia.
    """
    a, r = cabecera["audio"], cabecera["reglas"]
    if a["codec"] not in CODECS:
        raise ErrorFormato(f"códec desconocido: {a['codec']}")
    if a["codec"] == "flac" and a["muestras_por_trama"] > FLAC_MAX_BLOQUE:
        raise ErrorFormato(f"en FLAC, como mucho {FLAC_MAX_BLOQUE} muestras por trama")
    indicadores = ((1 if r.get("transferible") else 0) | (2 if r.get("bluetooth") else 0) |
                   (4 if a["codec"] == "flac" else 0))
    return struct.pack(">4sBBBBIIII", b"SGR1", 1, NIVELES[r["nivel_minimo"]],
                       indicadores, a["canales"], a["frecuencia"],
                       a["muestras_por_trama"], num_tramas, r.get("revocaciones", 0))


def etiqueta(reglas_bin: bytes) -> bytes:
    """Etiqueta OAEP que liga la licencia a las reglas (acaba en byte cero,
    como exige el TPM; 33 bytes, cabe en cualquier TPM)."""
    return hashlib.sha256(reglas_bin).hexdigest()[:32].encode() + b"\0"


def envolver_clave(clave: bytes, publica_pem: bytes, etiqueta_oaep: bytes) -> bytes:
    pub = serialization.load_pem_public_key(publica_pem)
    return pub.encrypt(clave, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                           algorithm=hashes.SHA256(),
                                           label=etiqueta_oaep))


def publica_pem_de_modulo(modulo: bytes) -> bytes:
    """PEM de una clave RSA (e = 65537) a partir de su módulo (como la TA de N1)."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    pub = rsa.RSAPublicNumbers(65537, int.from_bytes(modulo, "big")).public_key()
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def publica_pem_de_tpm(tpm2b_public: bytes) -> bytes:
    """PEM de una clave RSA a partir de su TPM2B_PUBLIC (como clave.pub o d.pub)."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    p = 2  # tras el tamaño del TPM2B
    tipo, _alg_nombre, _atributos = struct.unpack_from(">HHI", tpm2b_public, p); p += 8
    if tipo != 0x0001:
        raise ErrorFormato("la clave del dispositivo no es RSA")
    (n,) = struct.unpack_from(">H", tpm2b_public, p); p += 2 + n      # authPolicy
    (sim,) = struct.unpack_from(">H", tpm2b_public, p); p += 2
    if sim != 0x0010:
        p += 4
    (esq,) = struct.unpack_from(">H", tpm2b_public, p); p += 2
    if esq != 0x0010:
        p += 2
    _bits, exp = struct.unpack_from(">HI", tpm2b_public, p); p += 6
    (n,) = struct.unpack_from(">H", tpm2b_public, p); p += 2
    modulo = int.from_bytes(tpm2b_public[p:p + n], "big")
    pub = rsa.RSAPublicNumbers(exp or 65537, modulo).public_key()
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


# -- lectura y escritura -------------------------------------------------------
def _cuerpo(cabecera: dict, tramas) -> bytes:
    cab = json.dumps(cabecera, ensure_ascii=False, sort_keys=True).encode()
    partes = [MAGIA, struct.pack(">I", len(cab)), cab, struct.pack(">I", len(tramas))]
    for t in tramas:
        partes += [struct.pack(">I", len(t)), t]
    return b"".join(partes)


def escribir(ruta: str, cabecera: dict, tramas, clave_firma: ed25519.Ed25519PrivateKey):
    cuerpo = _cuerpo(cabecera, tramas)
    firma = clave_firma.sign(hashlib.sha256(cuerpo).digest())
    with open(ruta, "wb") as f:
        f.write(cuerpo + struct.pack(">H", len(firma)) + firma)


def leer(ruta: str):
    with open(ruta, "rb") as f:
        datos = f.read()
    if not datos.startswith(MAGIA):
        raise ErrorFormato("no es un archivo .signet")
    try:
        p = len(MAGIA)
        (n,) = struct.unpack_from(">I", datos, p); p += 4
        cabecera = json.loads(datos[p:p + n]); p += n
        (nt,) = struct.unpack_from(">I", datos, p); p += 4
        tramas = []
        for _ in range(nt):
            (lt,) = struct.unpack_from(">I", datos, p); p += 4
            tramas.append(datos[p:p + lt]); p += lt
        cuerpo = datos[:p]
        (lf,) = struct.unpack_from(">H", datos, p); p += 2
        firma = datos[p:p + lf]
    except Exception as e:
        raise ErrorFormato(f"archivo dañado o modificado ({e})")
    return cabecera, tramas, cuerpo, firma


def verificar_firma(cuerpo: bytes, firma: bytes, publica_pem: bytes):
    pub = serialization.load_pem_public_key(publica_pem)
    try:
        pub.verify(firma, hashlib.sha256(cuerpo).digest())
    except InvalidSignature:
        raise ErrorFormato("FIRMA NO VÁLIDA: el archivo ha sido modificado o no "
                           "lo ha publicado esta discográfica")
