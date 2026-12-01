#!/usr/bin/env python3
"""Genera signet_raices.h con los certificados raíz de los fabricantes de TPM
en los que confía el módulo: la EK de un TPM solo vale si su certificado lleva
a una de estas raíces. Van compiladas en el módulo, como la autoridad.

    generar_raices.py signet_raices.h RAIZ.pem [RAIZ.pem ...]
    generar_raices.py --nombre signet_fundacion signet_fundacion.h CERT.pem

En las pruebas, la única raíz es la del fabricante de pruebas que crea
n2/fabricar_tpm.sh. En un equipo real irían las de los fabricantes (Infineon,
Nuvoton, STMicroelectronics, Intel, AMD, Microsoft para Pluton...). También
vale un intermedio: se confía en él como si fuera raíz.
"""
import sys

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

args = sys.argv[1:]
nombre = "signet_raices"
if args[:1] == ["--nombre"]:
    nombre, args = args[1], args[2:]
salida, pems = args[0], args[1:]
guarda = nombre.upper() + "_H"
certs = []
for ruta in pems:
    for c in x509.load_pem_x509_certificates(open(ruta, "rb").read()):
        certs.append((c.subject.rfc4514_string(), c.public_bytes(Encoding.DER)))
if not certs:
    sys.exit("hace falta al menos una raíz")


def bytes_c(b):
    return ",\n".join("\t" + ", ".join(f"0x{x:02x}" for x in b[i:i + 12])
                      for i in range(0, len(b), 12))


partes = [f"/* {sujeto.replace('*/', '* /')} */\nstatic const u8 {nombre}_{i}[] = {{\n{bytes_c(der)}\n}};\n"
          for i, (sujeto, der) in enumerate(certs)]
lista = "\n".join(f"\t{{ {nombre}_{i}, sizeof({nombre}_{i}) }}," for i in range(len(certs)))
open(salida, "w").write(f"""/* Generado por generar_raices.py: no editar. */
#ifndef {guarda}
#define {guarda}

#include "signet_plat.h"

/* Certificados X.509 (DER): {nombre}. */
{chr(10).join(partes)}
static const struct sl_der {nombre}[] = {{
{lista}
}};

#endif
""")
