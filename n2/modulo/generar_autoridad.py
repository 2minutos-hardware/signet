#!/usr/bin/env python3
"""Genera signet_autoridad.h con la clave pública de la autoridad que firma los
estados de arranque válidos (la distribución). Va compilada en el módulo.

    generar_autoridad.py autoridad.pem signet_autoridad.h
    generar_autoridad.py --tienda tienda.pem signet_tienda.h

Con --tienda, la clave de la tienda que firma las listas de revocaciones.
"""
import sys

from cryptography.hazmat.primitives import serialization

tienda = sys.argv[1] == "--tienda"
if tienda:
    del sys.argv[1]
nombre = "signet_tienda" if tienda else "signet_autoridad"
que = ("Tienda que firma las listas de revocaciones" if tienda else
       "Autoridad que firma los estados de arranque válidos")
pem = open(sys.argv[1], "rb").read()
try:
    pub = serialization.load_pem_public_key(pem)
except ValueError:      # también vale la privada: solo se usa su parte pública
    pub = serialization.load_pem_private_key(pem, password=None).public_key()
n = pub.public_numbers()
if n.e != 65537 or n.n.bit_length() != 2048:
    sys.exit("la clave debe ser RSA-2048 con e = 65537")
m = n.n.to_bytes(256, "big")
filas = ",\n".join("\t" + ", ".join(f"0x{b:02x}" for b in m[i:i + 12]) for i in range(0, 256, 12))
open(sys.argv[2], "w").write(f"""/* Generado por generar_autoridad.py: no editar. */
#ifndef {nombre.upper()}_H
#define {nombre.upper()}_H

#include "signet_tpm.h"

/* {que} (RSA-2048, e = 65537). */
static const struct sl_autoridad {nombre} = {{ {{
{filas}
}} }};

#endif
""")
