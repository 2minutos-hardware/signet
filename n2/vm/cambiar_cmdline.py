#!/usr/bin/env python3
"""Copia una UKI cambiando un byte de su sección .cmdline, sin tocar la firma
(para probar que el módulo no autoaprueba una UKI modificada).

    cambiar_cmdline.py UKI.efi SALIDA.efi
"""
import sys

import pefile

pe = pefile.PE(sys.argv[1])
s = [x for x in pe.sections if x.Name.startswith(b".cmdline")][0]
b = bytearray(open(sys.argv[1], "rb").read())
b[s.PointerToRawData] ^= 0x20
open(sys.argv[2], "wb").write(b)
