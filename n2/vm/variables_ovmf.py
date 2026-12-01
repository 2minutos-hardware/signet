#!/usr/bin/env python3
"""Saca variables de un archivo de variables de OVMF (OVMF_VARS*.fd).

    variables_ovmf.py OVMF_VARS.fd NOMBRE SALIDA     (por ejemplo, db o dbx)

Escribe los datos de la variable (para db, KEK y dbx, una lista de firmas
EFI_SIGNATURE_LIST, lo que efi-updatevar y sign-efi-sig-list llaman «.esl»).
Sirve para empezar unas variables con claves propias (PK y KEK) pero con el db
y el dbx de Microsoft, para que el shim firmado por Microsoft siga arrancando.

Formato: un volumen de firmware con un almacén de variables autenticadas;
cada variable empieza por 0x55AA y lleva una cabecera de 60 bytes
(AUTHENTICATED_VARIABLE_HEADER), el nombre en UTF-16 y los datos.
"""
import struct
import sys

VAR_ADDED = 0x3F          # estado de una variable válida (con los bits de borrado sin tocar)


def variables(datos):
    i = 0
    while True:
        i = datos.find(b"\xaa\x55", i)
        if i < 0 or i + 60 > len(datos):
            return
        (inicio, estado, _r, atributos, _cuenta, _tiempo, _clave, tam_nombre,
         tam_datos, guid) = struct.unpack_from("<HBBIQ16sIII16s", datos, i)
        nombre_ini = i + 60
        datos_ini = nombre_ini + tam_nombre
        if (inicio != 0x55AA or tam_nombre == 0 or tam_nombre > 1024
                or datos_ini + tam_datos > len(datos)):
            i += 2
            continue
        nombre = datos[nombre_ini:datos_ini].decode("utf-16-le", "replace").rstrip("\0")
        yield nombre, estado, atributos, datos[datos_ini:datos_ini + tam_datos]
        i = (datos_ini + tam_datos + 3) & ~3


def main():
    ruta, buscado, salida = sys.argv[1:4]
    encontrada = None
    for nombre, estado, _atr, valor in variables(open(ruta, "rb").read()):
        if nombre == buscado and estado == VAR_ADDED:
            encontrada = valor          # la última válida es la vigente
    if encontrada is None:
        sys.exit(f"no hay variable {buscado} en {ruta}")
    open(salida, "wb").write(encontrada)
    print(f"{buscado}: {len(encontrada)} bytes")


if __name__ == "__main__":
    main()
