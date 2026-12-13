#!/usr/bin/env python3
"""Genera signet_shim.h: las huellas (SHA-256 del DER) de los certificados de
proveedor que trae cada shim conocido en su sección .vendor_cert.

    generar_shim.py signet_shim.h SHIM.efi [SHIM.efi ...]

shim copia en MokListRT (y mide en el PCR 14 como «MokList») sus certificados
de proveedor seguidos de las MOK que ha inscrito el usuario. Al aprovisionar,
el módulo solo acepta en esa lista los certificados de la fundación y estos:
cualquier otro es una MOK cuya clave puede tener root (SPEC 10.4). Un shim de
otra distribución que no esté aquí hace que el módulo no aprovisione.

Ahora: Ubuntu (Canonical Ltd. Master Certificate Authority) y Debian (Debian
Secure Boot CA), de sus paquetes shim-signed.
"""
import hashlib
import struct
import sys

from cryptography import x509


def vendor_cert(ruta):
    d = open(ruta, "rb").read()
    e = struct.unpack_from("<I", d, 0x3c)[0]
    ns, = struct.unpack_from("<H", d, e + 6)
    simbolos, nsim = struct.unpack_from("<II", d, e + 12)
    so, = struct.unpack_from("<H", d, e + 20)
    tabla, cadenas = e + 24 + so, simbolos + 18 * nsim
    for i in range(ns):
        p = tabla + 40 * i
        nombre = d[p:p + 8].rstrip(b"\0")
        if nombre.startswith(b"/"):          # nombre largo, en la tabla de cadenas
            o = cadenas + int(nombre[1:])
            nombre = d[o:d.index(b"\0", o)]
        if nombre == b".vendor_cert":
            pos, = struct.unpack_from("<I", d, p + 20)
            tam, = struct.unpack_from("<I", d, p + 16)
            s = d[pos:pos + tam]
            n, _, o, _ = struct.unpack_from("<IIII", s, 0)
            return s[o:o + n]
    sys.exit(f"{ruta}: no tiene .vendor_cert")


def certificados(a):
    if a[:2] == b"\x30\x82":                  # un certificado DER
        return [a]
    out, p = [], 0                            # vendor_db: listas de firmas EFI
    while p + 28 <= len(a):
        tam_lista, tam_cab, tam_firma = struct.unpack_from("<III", a, p + 16)
        if not tam_lista:
            break
        q = p + 28 + tam_cab
        while q + tam_firma <= p + tam_lista:
            out.append(a[q + 16:q + tam_firma])
            q += tam_firma
        p += tam_lista
    return out


def main():
    salida, shims = sys.argv[1], sys.argv[2:]
    huellas = {}
    for ruta in shims:
        for der in certificados(vendor_cert(ruta)):
            nombre = x509.load_der_x509_certificate(der).subject.rfc4514_string()
            huellas[hashlib.sha256(der).digest()] = nombre
    with open(salida, "w") as f:
        f.write("/* Generado por generar_shim.py: no editar. */\n"
                "#ifndef SIGNET_SHIM_H\n#define SIGNET_SHIM_H\n\n"
                '#include "signet_plat.h"\n\n'
                "/* SHA-256 del DER de los certificados de proveedor de shim. */\n"
                "static const u8 signet_shim[][32] = {\n")
        for h, nombre in sorted(huellas.items(), key=lambda x: x[1]):
            f.write(f"\t/* {nombre} */\n\t{{ " +
                    ", ".join(f"0x{b:02x}" for b in h[:16]) + ",\n\t  " +
                    ", ".join(f"0x{b:02x}" for b in h[16:]) + " },\n")
        f.write("};\n\n#endif\n")
    for h, nombre in huellas.items():
        print(h.hex()[:16], nombre)


if __name__ == "__main__":
    main()
