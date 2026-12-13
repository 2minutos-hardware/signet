#!/usr/bin/env python3
"""Semillas para los arneses de fuzzing (entradas válidas para empezar).

    python3 semillas.py DIR      ->  DIR/flac, DIR/uki, DIR/registros, DIR/tpm
"""
import hashlib
import os
import struct
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(AQUI))))


def guardar(d, nombre, datos):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, nombre), "wb") as f:
        f.write(datos)


def flac(d):
    import numpy as np
    from signet import audio, flac as fl
    x = np.round(audio.cancion_demo(1.0) * 32767).astype(np.int16)
    for nivel in (0, 5, 8):
        for canales in (1, 2):
            xc = x[:, :canales]
            for i, t in enumerate(fl.codificar(xc, 44100, 1152, nivel)[1][:4]):
                guardar(d, f"n{nivel}c{canales}_{i}", bytes([canales - 1]) + t)


def pe(secciones, firma=b"\x30\x03\x02\x01\x01", dw=None):
    """PE32+ mínimo, como una UKI: cabeceras, secciones y la tabla de certificados."""
    pe_off, ns = 0x40, len(secciones)
    opt = pe_off + 24
    tam_opt = 112 + 16 * 8
    sec = opt + tam_opt
    cab = 0x400
    datos, pos = b"", cab
    tabla = b""
    for nombre, cont in secciones:
        tabla += (nombre.encode().ljust(8, b"\0") + struct.pack("<IIII", len(cont), 0x1000, len(cont), pos)
                  + bytes(16))
        datos += cont
        pos += len(cont)
    cert = struct.pack("<IHH", dw if dw is not None else 8 + len(firma), 0x0200, 0x0002) + firma
    b = bytearray(cab)
    b[0:2] = b"MZ"
    b[0x3c:0x40] = struct.pack("<I", pe_off)
    b[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HH", b, pe_off + 4, 0x8664, ns)
    struct.pack_into("<H", b, pe_off + 20, tam_opt)
    struct.pack_into("<H", b, opt, 0x20b)
    struct.pack_into("<I", b, opt + 60, cab)
    struct.pack_into("<I", b, opt + 108, 16)
    struct.pack_into("<II", b, opt + 112 + 4 * 8, cab + len(datos), len(cert))
    b[sec:sec + len(tabla)] = tabla
    return bytes(b) + datos + cert


def uki(d):
    base = [(".linux", b"\x90" * 64), (".osrel", b"ID=signet\n"), (".cmdline", b"quiet\n"),
            (".initrd", b"\x1f\x8b" + bytes(30)), (".signet", b"version=3\n")]
    guardar(d, "uki", pe(base))
    guardar(d, "uki_sin_version", pe(base[:4]))
    guardar(d, "uki_dw_corto", pe(base, dw=4))
    guardar(d, "uki_dup", pe(base + [(".linux", b"x" * 8)]))


def var(guid, nombre, datos):
    n = nombre.encode("utf-16-le")
    return guid + struct.pack("<QQ", len(nombre), len(datos)) + n + datos


def registro():
    spec = (b"Spec ID Event03\0" + struct.pack("<IBBBB", 0, 0, 2, 0, 2) + struct.pack("<I", 1)
            + struct.pack("<HH", 0x000B, 32) + b"\0")
    r = struct.pack("<II", 0, 3) + bytes(20) + struct.pack("<I", len(spec)) + spec
    glob = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
    db = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
    for tipo, ev in ((0x80000001, var(glob, "SecureBoot", b"\x01")),
                     (0x80000001, var(glob, "PK", b"pk" * 20)),
                     (0x80000001, var(glob, "KEK", b"kek" * 20)),
                     (0x80000001, var(db, "db", b"db" * 40)),
                     (0x80000001, var(db, "dbx", b"x" * 100)),
                     (0x00000004, b"\0\0\0\0")):
        r += (struct.pack("<III", 7, tipo, 1) + struct.pack("<H", 0x000B) + hashlib.sha256(ev).digest()
              + struct.pack("<I", len(ev)) + ev)
    return r


def registros(d):
    guardar(d, "lista", b"\0" + b"SGD1" + struct.pack(">II", 1, 2) + bytes(8) + b"\1" * 8 + bytes(256))
    guardar(d, "aprobacion", b"\1" + b"SGA1" + bytes(32) + struct.pack(">I", 1) + bytes(256))
    guardar(d, "local", b"\2" + b"SGL1" + bytes(32) + struct.pack(">Q", 5) + bytes(256))
    guardar(d, "revocacion", b"\3" + b"SGV1" + struct.pack(">I", 2) + bytes(256))
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        import datetime
        k = ec.generate_private_key(ec.SECP256R1())
        nombre = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "semilla")])
        ahora = datetime.datetime(2026, 1, 1)
        c = (x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre)
             .public_key(k.public_key()).serial_number(1).not_valid_before(ahora)
             .not_valid_after(ahora + datetime.timedelta(days=1)).sign(k, hashes.SHA256()))
        der = c.public_bytes(serialization.Encoding.DER)
        guardar(d, "cadena", b"\4" + der + der)
        # Lista MOK: un certificado X.509 y un resumen SHA-256 (con dueño shim).
        x509_guid = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")
        sha_guid = bytes.fromhex("2616c4c14c509240aca941f936934328")
        dueno = bytes.fromhex("50ab5d6046e00043abb63dd810dd8b23")
        esl = (x509_guid + struct.pack("<III", 28 + 16 + len(der), 0, 16 + len(der)) + dueno + der +
               sha_guid + struct.pack("<III", 28 + 48, 0, 48) + dueno + bytes(32))
        guardar(d, "mok", b"\6" + esl)
    except ImportError:
        pass
    guardar(d, "registro_ipl", b"\5" + registro())
    guardar(d, "registro", b"\7" + registro())


def main():
    d = sys.argv[1]
    flac(os.path.join(d, "flac"))
    uki(os.path.join(d, "uki"))
    registros(os.path.join(d, "registros"))
    os.makedirs(os.path.join(d, "tpm"), exist_ok=True)
    guardar(os.path.join(d, "tpm"), "vacia", b"")


if __name__ == "__main__":
    main()
