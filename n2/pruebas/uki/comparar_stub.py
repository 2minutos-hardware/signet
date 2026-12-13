#!/usr/bin/env python3
"""¿Calcula el módulo el mismo PCR 11 que deja systemd-stub de verdad?

La autoaprobación de UKI (n2/modulo/signet_uki.c) calcula, sin arrancarla, el
PCR 11 que dejará una UKI. Si se equivoca con una UKI rara, aprobaría un valor
que no es el que mide systemd-stub. Esta prueba construye UKI normales y raras
(secciones repetidas, nombres con basura tras el NUL, secciones vacías, orden
distinto en el archivo, relleno no nulo...) con varios stubs de systemd, las
arranca en QEMU con OVMF y swtpm (sin Secure Boot: el stub mide igual), lee el
PCR 11 desde un initrd mínimo y lo compara con lo que dice prueba_uki.

Para cada UKI, una de dos:
  - el módulo la acepta y su PCR 11 es exactamente el que deja el stub; o
  - el módulo la rechaza (no sabe medirla con seguridad).
Que la acepte con otro valor es un fallo.

    comparar_stub.py --kernel vmlinuz --prueba prueba_uki [--casos a,b] STUB...

Pensado para Actions (uki-stub.yml): arranca una VM por caso y stub.
"""
import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

OVMF = "/usr/share/OVMF"
CMDLINE = b"console=ttyS0 panic=-1 rdinit=/init"
SCN_DATOS = 0x40000040          # datos inicializados, lectura


# -- construir una UKI (como ukify, pero dejando hacer cosas raras) ----------
def alinear(x, a):
    return (x + a - 1) // a * a


def construir(stub, secciones, orden_tabla=None, relleno=b"\0"):
    """stub + secciones [(nombre de 8 bytes o menos, datos)]. Los datos van en
    el archivo en el orden dado; orden_tabla permuta la tabla de secciones."""
    d = bytearray(stub)
    e = struct.unpack_from("<I", d, 0x3c)[0]
    ns, = struct.unpack_from("<H", d, e + 6)
    so, = struct.unpack_from("<H", d, e + 20)
    opt = e + 24
    sa, fa = struct.unpack_from("<II", d, opt + 32)
    cab, = struct.unpack_from("<I", d, opt + 60)
    tabla = opt + so
    existentes = [bytes(d[tabla + 40 * i:tabla + 40 * i + 40]) for i in range(ns)]
    fin_va = max(struct.unpack_from("<I", s, 12)[0] + max(struct.unpack_from("<I", s, 8)[0],
                 struct.unpack_from("<I", s, 16)[0]) for s in existentes)
    fin_arch = max(struct.unpack_from("<I", s, 20)[0] + struct.unpack_from("<I", s, 16)[0]
                   for s in existentes)
    # sin firma: se quita la tabla de certificados y lo que haya detrás
    struct.pack_into("<II", d, opt + 112 + 4 * 8, 0, 0)
    del d[fin_arch:]
    nuevas = []
    va = alinear(fin_va, sa)
    for nombre, datos in secciones:
        cab_s = bytearray(40)
        cab_s[:len(nombre)] = nombre
        if datos:
            pos = alinear(len(d), fa)
            d += b"\0" * (pos - len(d))
            bruto = alinear(len(datos), fa)
            d += datos + (relleno * bruto)[:bruto - len(datos)]
        else:
            pos, bruto = 0, 0
        struct.pack_into("<IIII", cab_s, 8, len(datos), va, bruto, pos)
        struct.pack_into("<I", cab_s, 36, SCN_DATOS)
        nuevas.append(bytes(cab_s))
        va = alinear(va + max(len(datos), 1), sa)
    if orden_tabla:
        nuevas = [nuevas[i] for i in orden_tabla]
    todas = existentes + nuevas
    assert tabla + 40 * len(todas) <= cab, "no caben más secciones en la cabecera"
    for i, s in enumerate(todas):
        d[tabla + 40 * i:tabla + 40 * i + 40] = s
    struct.pack_into("<H", d, e + 6, len(todas))
    struct.pack_into("<I", d, opt + 56, va)                 # SizeOfImage
    d += b"\0" * (alinear(len(d), 8) - len(d))
    return bytes(d)


def bmp_1x1():
    pix = b"\x00\x80\xff\x00"
    return (b"BM" + struct.pack("<IHHI", 54 + len(pix), 0, 0, 54) +
            struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, 24, 0, len(pix), 2835, 2835, 0, 0) + pix)


def cpio(entradas):
    """Archivo cpio «newc»: [(nombre, modo, datos)]."""
    out = bytearray()
    for i, (nombre, modo, datos) in enumerate(entradas + [("TRAILER!!!", 0, b"")]):
        n = nombre.encode() + b"\0"
        out += b"070701" + b"".join(b"%08X" % v for v in (
            i + 1, modo, 0, 0, 1, 0, len(datos), 0, 0, 0, 0, len(n), 0)) + n
        out += b"\0" * (alinear(len(out), 4) - len(out)) + datos
        out += b"\0" * (alinear(len(out), 4) - len(out))
    return bytes(out)


def initrd(busybox):
    script = (b"#!/bin/busybox sh\n"
              b"/bin/busybox mount -t sysfs s /sys\n"
              b"/bin/busybox mount -t devtmpfs d /dev\n"
              b"for i in 1 2 3 4 5 6 7 8 9 10; do\n"
              b"  [ -e /sys/class/tpm/tpm0/pcr-sha256/11 ] && break; /bin/busybox sleep 1\n"
              b"done\n"
              b"echo \"PCR11=$(/bin/busybox cat /sys/class/tpm/tpm0/pcr-sha256/11)\"\n"
              b"/bin/busybox poweroff -f\n")
    return cpio([("bin", 0o40755, b""), ("sys", 0o40755, b""), ("dev", 0o40755, b""),
                 ("bin/busybox", 0o100755, open(busybox, "rb").read()),
                 ("init", 0o100755, script)])


def casos(kernel, rd):
    osrel = b'ID=prueba\nNAME="Prueba de Signet"\n'
    base = [(b".osrel", osrel), (b".cmdline", CMDLINE), (b".uname", b"6.0.0-prueba"),
            (b".signet", b"version=3"), (b".initrd", rd), (b".linux", kernel)]

    def con(*extra, quitar=()):
        s = [x for x in base if x[0] not in quitar]
        return list(extra) + s

    pem = (b"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n"
           b"-----END PUBLIC KEY-----\n")
    ucode = cpio([("kernel", 0o40755, b""), ("kernel/x86", 0o40755, b""),
                  ("kernel/x86/microcode", 0o40755, b""),
                  ("kernel/x86/microcode/GenuineIntel.bin", 0o100644, b"\0" * 64)])
    return {
        "normal": dict(secciones=base),
        "pcrsig y pcrpkey": dict(secciones=con((b".pcrpkey", pem), (b".pcrsig", b"{}"))),
        "splash": dict(secciones=con((b".splash", bmp_1x1()))),
        "ucode": dict(secciones=con((b".ucode", ucode))),
        ".cmdline repetida": dict(secciones=con((b".cmdline", CMDLINE + b" quiet"))),
        "basura tras el NUL": dict(secciones=con((b".osrel\0Z", b"ID=otra\n"))),
        "basura tras el NUL, sola": dict(secciones=con((b".osrel\0Z", osrel),
                                                      quitar=(b".osrel",))),
        "sección vacía": dict(secciones=con((b".uname", b""), quitar=(b".uname",))),
        "tabla en otro orden": dict(secciones=base, orden_tabla=[5, 3, 1, 0, 4, 2]),
        "mayúsculas": dict(secciones=con((b".CMDLINE", b"otra"))),
        "relleno no nulo": dict(secciones=base, relleno=b"\xaa"),
        "nombre de 8 letras": dict(secciones=con((b".cmdlin\xff", b"otra"))),
        "hwids": dict(secciones=con((b".hwids", b"\0" * 64))),
        "stub sin versión": dict(secciones=base, sin_version=True),
        ".profile": dict(secciones=base + [(b".profile", b"ID=otro\n"),
                                           (b".cmdline", CMDLINE + b" quiet")]),
    }


# -- medir ---------------------------------------------------------------------
def extender(pcr, datos):
    return hashlib.sha256(pcr + hashlib.sha256(datos).digest()).digest()


def firmar(uki, clave, cert, d):
    a, b = os.path.join(d, "u.efi"), os.path.join(d, "u.firmada.efi")
    open(a, "wb").write(uki)
    subprocess.run(["sbsign", "--key", clave, "--cert", cert, "--output", b, a],
                   check=True, capture_output=True)
    return b


def modulo(prueba, uki):
    r = subprocess.run([prueba, uki], capture_output=True, text=True)
    rc = int(re.search(r"examinar (-?\d+)", r.stdout).group(1))
    pcr = re.search(r"pcr11 ([0-9a-f]{64})", r.stdout).group(1)
    return rc, pcr


def arrancar(uki, d, kvm):
    esp = os.path.join(d, "esp")
    os.makedirs(os.path.join(esp, "EFI", "BOOT"), exist_ok=True)
    shutil.copy(uki, os.path.join(esp, "EFI", "BOOT", "BOOTX64.EFI"))
    vars_fd = os.path.join(d, "vars.fd")
    shutil.copy(os.path.join(OVMF, "OVMF_VARS_4M.fd"), vars_fd)
    tpm = os.path.join(d, "tpm")
    os.makedirs(tpm, exist_ok=True)
    sock = os.path.join(tpm, "sock")
    sw = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={tpm}",
                           "--ctrl", f"type=unixio,path={sock}", "--flags", "startup-clear"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    try:
        r = subprocess.run(
            ["timeout", "300", "qemu-system-x86_64", "-machine", "q35",
             *(["-accel", "kvm", "-cpu", "host"] if kvm else []),
             "-m", "1024", "-nographic", "-no-reboot", "-nic", "none",
             "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF}/OVMF_CODE_4M.fd",
             "-drive", f"if=pflash,format=raw,unit=1,file={vars_fd}",
             "-chardev", f"socket,id=chrtpm,path={sock}",
             "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0",
             "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{esp}",
             "-device", "virtio-blk-pci,drive=esp"],
            capture_output=True, text=True, errors="replace")
    finally:
        sw.kill()
        sw.wait()
    m = re.search(r"PCR11=([0-9a-fA-F]{64})", r.stdout)
    return (m.group(1).lower() if m else None), r.stdout


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--kernel", required=True)
    p.add_argument("--prueba", required=True, help="binario de n2/pruebas/prueba_uki.c")
    p.add_argument("--busybox", default="/bin/busybox", help="busybox estático")
    p.add_argument("--casos", help="solo estos casos (separados por comas)")
    p.add_argument("--sin-arrancar", action="store_true", help="solo el módulo")
    p.add_argument("stubs", nargs="+")
    a = p.parse_args()
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    kernel = open(a.kernel, "rb").read()
    rd = initrd(a.busybox)
    todos = casos(kernel, rd)
    nombres = a.casos.split(",") if a.casos else list(todos)
    fallos = 0
    with tempfile.TemporaryDirectory() as d:
        clave, cert = os.path.join(d, "k.key"), os.path.join(d, "k.pem")
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=prueba", "-days", "1", "-keyout", clave, "-out", cert],
                       check=True, capture_output=True)
        for stub in a.stubs:
            print(f"== {stub}", flush=True)
            sb = open(stub, "rb").read()
            for nombre in nombres:
                c = todos[nombre]
                s = sb.replace(b"LoaderInfo: systemd-stub ", b"LoaderInfo: otro-stub    ") \
                    if c.get("sin_version") else sb
                uki = construir(s, c["secciones"], c.get("orden_tabla"), c.get("relleno", b"\0"))
                dd = tempfile.mkdtemp(dir=d)
                f = firmar(uki, clave, cert, dd)
                rc, pcr_mod = modulo(a.prueba, f)
                if a.sin_arrancar:
                    print(f"  {nombre:<28} módulo: {'rechaza' if rc else pcr_mod[:16]}")
                    continue
                crudo, salida = arrancar(f, dd, kvm)
                if crudo is None:
                    estado = "NO ARRANCA" + ("" if rc else " (el módulo la acepta)")
                    if rc == 0:
                        fallos += 1
                        print(salida[-3000:])
                else:
                    real = extender(bytes.fromhex(crudo), b"enter-initrd").hex()
                    if rc:
                        estado = "el módulo la rechaza (el stub deja " + real[:16] + ")"
                    elif real == pcr_mod:
                        estado = "IGUAL " + real[:16]
                    else:
                        estado = f"DISTINTO: stub {real[:16]}, módulo {pcr_mod[:16]}"
                        fallos += 1
                print(f"  {nombre:<28} {estado}", flush=True)
                shutil.rmtree(dd)
    print("FALLOS:", fallos)
    sys.exit(1 if fallos else 0)


if __name__ == "__main__":
    main()
