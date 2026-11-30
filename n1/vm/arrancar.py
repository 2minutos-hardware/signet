#!/usr/bin/env python3
"""Arranca la VM ARM de N1 (QEMU virt con TrustZone: TF-A, OP-TEE, U-Boot y
Linux) y muestra la consola del mundo normal.

    n1/vm/arrancar.py [--tiempo SEGUNDOS]

La VM ejecuta n1/vm/compartido/tarea.sh y se apaga. La UART segura (lo que
escribe OP-TEE, y el «DAC») se guarda en n1/vm/compartido/uart_segura.log;
n1/vm/dac.py saca de ahí el audio.
"""
import argparse
import os
import re
import select
import subprocess
import sys
import time

VM = os.path.dirname(os.path.abspath(__file__))
C = os.path.join(os.path.dirname(VM), "construccion")
COMP = os.path.join(VM, "compartido")
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\r")
# U-Boot no arranca solo: carga el kernel (85 MB) en 0x40400000 y ahí choca con
# la memoria compartida de OP-TEE (0x42000000, reservada en el DT). Se le dan
# estas órdenes; QEMU le pasa el kernel y el initramfs por fw_cfg.
ORDENES_UBOOT = (b"qfw load 0x48000000 0x50000000; "
                 b"booti 0x48000000 0x50000000:${filesize} ${fdtcontroladdr}\r")


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--tiempo", type=int, default=600)
    a = p.parse_args()
    os.makedirs(COMP, exist_ok=True)
    qemu = [
        "qemu-system-aarch64",
        "-machine", "virt,secure=on,gic-version=3,virtualization=false,acpi=off,mte=off",
        # «max» tiene FEAT_RNG (RNDR), que OP-TEE usa para sembrar su generador
        # (véase vm/parches/); sus extensiones de puntero y SVE, sin uso aquí.
        "-cpu", "max,pauth=off,sve=off,sme=off", "-smp", "2", "-m", "1024",
        "-bios", os.path.join(C, "flash.bin"),
        "-kernel", os.path.join(C, "linux", "arch", "arm64", "boot", "Image"),
        "-initrd", os.path.join(C, "initrd.cpio.gz"),
        "-append", "console=ttyAMA0 rdinit=/init loglevel=4",
        "-serial", "stdio",
        "-serial", f"file:{os.path.join(COMP, 'uart_segura.log')}",
        "-virtfs", f"local,path={COMP},mount_tag=salida,security_model=none",
        "-display", "none", "-monitor", "none", "-nic", "none",
    ]
    proc = subprocess.Popen(qemu, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    fin = time.time() + a.tiempo
    ventana, uboot = b"", False
    with open(os.path.join(COMP, "consola.log"), "wb") as log:
        while proc.poll() is None and time.time() < fin:
            listos, _, _ = select.select([proc.stdout], [], [], 0.2)
            if not listos:
                continue
            datos = os.read(proc.stdout.fileno(), 65536)
            if not datos:
                break
            log.write(datos)
            log.flush()
            limpio = ANSI.sub(b"", datos)
            sys.stdout.buffer.write(limpio)
            sys.stdout.flush()
            ventana = (ventana + limpio)[-2000:]
            if not uboot and ventana.rstrip().endswith(b"=>"):
                uboot = True
                print("\n[arrancar] U-Boot espera órdenes: cargo el kernel por fw_cfg", flush=True)
                proc.stdin.write(ORDENES_UBOOT)
                proc.stdin.flush()
            if b"reboot: Power down" in ventana:
                time.sleep(1)
                break
    if proc.poll() is None:
        if time.time() >= fin:
            print(f"\n[arrancar] tiempo agotado ({a.tiempo} s)", flush=True)
        proc.kill()
    proc.wait()


if __name__ == "__main__":
    main()
