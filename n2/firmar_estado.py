#!/usr/bin/env python3
"""La autoridad (la distribución): aprueba UKI y revoca versiones antiguas.

Las aprobaciones y revocaciones son genéricas, iguales para todos los
dispositivos. Cada dispositivo las comprueba con su TPM y las convierte en
aprobaciones locales (signet.ko, SIGNET_IOC_CONVERTIR).

    firmar_estado.py aprobar --clave autoridad.pem --version 2 --uki uki_v2.efi -o v2.apr
    firmar_estado.py aprobar --clave autoridad.pem --version 1 \\
        --suceso uki-v1 --suceso enter-initrd -o v1.apr        (pruebas con swtpm)
    firmar_estado.py revocar --clave autoridad.pem --hasta 2 -o hasta2.rev

Formatos (big-endian):
    aprobación  "SGA1" | PCR 11 en enter-initrd (32) | versión u32 | firma (256)
                firma = RSASSA-SHA256 de "signet-aprobacion" || PCR || versión
    revocación  "SGV1" | hasta u32 | firma (256)
                firma = RSASSA-SHA256 de "signet-revocacion" || hasta
"""
import argparse
import hashlib
import os
import struct
import subprocess
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

SECCIONES_MEDIDAS = (".linux", ".osrel", ".cmdline", ".initrd", ".uname", ".sbat", ".pcrpkey")


def pcr_tras(sucesos, inicial=bytes(32)):
    """Valor de un PCR SHA-256 tras extenderlo con SHA-256 de cada suceso."""
    v = inicial
    for s in sucesos:
        v = hashlib.sha256(v + hashlib.sha256(s.encode()).digest()).digest()
    return v


def pcr11_de_uki(ruta: str, fase: str = "enter-initrd") -> bytes:
    """PCR 11 que dejará la UKI en la fase dada, según systemd-measure."""
    import pefile
    pe = pefile.PE(ruta)
    with tempfile.TemporaryDirectory() as d:
        args = []
        for s in pe.sections:
            n = s.Name.rstrip(b"\0").decode()
            if n in SECCIONES_MEDIDAS:
                p = os.path.join(d, n[1:])
                with open(p, "wb") as f:
                    f.write(s.get_data()[:s.Misc_VirtualSize])
                args.append(f"--{n[1:]}={p}")
        r = subprocess.run(["/usr/lib/systemd/systemd-measure", "calculate",
                            "--bank=sha256", f"--phase={fase}", *args],
                           capture_output=True, text=True, check=True)
    return bytes.fromhex(r.stdout.strip().split("=")[-1])


def _firmar(clave_pem: bytes, mensaje: bytes) -> bytes:
    clave = serialization.load_pem_private_key(clave_pem, password=None)
    return clave.sign(mensaje, padding.PKCS1v15(), hashes.SHA256())


def aprobacion(clave_pem: bytes, pcr: bytes, version: int) -> bytes:
    mensaje = b"signet-aprobacion" + pcr + struct.pack(">I", version)
    return b"SGA1" + pcr + struct.pack(">I", version) + _firmar(clave_pem, mensaje)


def revocacion(clave_pem: bytes, hasta: int) -> bytes:
    mensaje = b"signet-revocacion" + struct.pack(">I", hasta)
    return b"SGV1" + struct.pack(">I", hasta) + _firmar(clave_pem, mensaje)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="orden", required=True)
    a = s.add_parser("aprobar")
    a.add_argument("--clave", required=True)
    a.add_argument("--version", type=int, required=True)
    a.add_argument("--uki", help="calcular el PCR 11 de esta UKI con systemd-measure")
    a.add_argument("--suceso", action="append", default=[],
                   help="o dar los sucesos extendidos en el PCR 11, en orden")
    a.add_argument("-o", "--salida", required=True)
    r = s.add_parser("revocar")
    r.add_argument("--clave", required=True)
    r.add_argument("--hasta", type=int, required=True)
    r.add_argument("-o", "--salida", required=True)
    a_ = p.parse_args()
    clave = open(a_.clave, "rb").read()
    if a_.orden == "aprobar":
        pcr = pcr11_de_uki(a_.uki) if a_.uki else pcr_tras(a_.suceso)
        datos = aprobacion(clave, pcr, a_.version)
        origen = os.path.basename(a_.uki) if a_.uki else " + ".join(a_.suceso)
        print(f"aprobada la versión {a_.version}: PCR 11 {pcr.hex()[:16]}… ({origen})")
    else:
        datos = revocacion(clave, a_.hasta)
        print(f"revocadas las versiones anteriores a la {a_.hasta}")
    with open(a_.salida, "wb") as f:
        f.write(datos)


if __name__ == "__main__":
    main()
