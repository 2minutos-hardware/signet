#!/usr/bin/env python3
"""Arranca la VM de N2 (QEMU + OVMF con Secure Boot + swtpm) y maneja su
consola serie: muestra lo que pasa y, si aparece MokManager, registra la MOK
pulsando las teclas que haría una persona.

    n2/vm/consola.py [--uki ARCHIVO.efi] [--sin-secureboot] [--vars OTRO.fd]
                     [--clave-mok CONTRASEÑA] [--tiempo SEGUNDOS]

La tarea que ejecuta la VM es n2/vm/compartido/tarea.sh (la escribe quien
llama). La VM se apaga sola al terminarla. Lo que llega a los «altavoces» se
graba en n2/vm/compartido/altavoces.wav.
"""
import argparse
import os
import re
import select
import shutil
import subprocess
import sys
import time

VM = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(os.path.dirname(VM))
OVMF = "/usr/share/OVMF"
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\r")
ABAJO, INTRO = b"\x1b[B", b"\r"
# shim dibuja el aviso en un cuadro: entre palabras puede haber cualquier espacio.
RECHAZO_SHIM = re.compile(rb"Verification\s+failed|Security\s+Violation")
# En máquinas más lentas (GitHub Actions: KVM anidado) todos los tiempos se
# multiplican por esto: límite del arranque, silencio y pausas de MokManager.
ESCALA = float(os.environ.get("SIGNET_ESCALA_TIEMPO", "1"))


def _swtpm(estado, nombre_tpm="tpm"):
    # Un TPM nuevo sale «de fábrica»: EK P-256 con su certificado y el
    # intermedio del fabricante de pruebas en NV (n2/fabricar_tpm.sh).
    subprocess.run([os.path.join(os.path.dirname(VM), "fabricar_tpm.sh"),
                    os.path.join(estado, nombre_tpm)], check=True)
    sock = os.path.join(estado, "swtpm.sock")
    if os.path.exists(sock):
        os.unlink(sock)
    p = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate",
                          f"dir={os.path.join(estado, nombre_tpm)}",
                          "--ctrl", f"type=unixio,path={sock}", "--terminate"])
    for _ in range(50):
        if os.path.exists(sock):
            return p, sock
        time.sleep(0.1)
    raise SystemExit("swtpm no ha arrancado")


def _qemu(a, sock):
    estado = os.path.join(VM, "estado")
    vars_fd = os.path.join(estado, a.vars)
    if not os.path.exists(vars_fd):
        # Unas variables nuevas parten de las normales (con la MOK de la
        # fundación) o, sin Secure Boot, de unas sin claves.
        origen = (os.path.join(OVMF, "OVMF_VARS_4M.fd") if a.sin_secureboot
                  else os.path.join(estado, "OVMF_VARS.fd"))
        shutil.copy(origen, vars_fd)
    comp = a.compartido
    return [
        "qemu-system-x86_64", "-name", "signet-n2",
        "-machine", "q35,smm=on", "-accel", "kvm", "-cpu", "host",
        "-m", "2048", "-smp", "2",
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF}/OVMF_CODE_4M.secboot.fd",
        "-drive", f"if=pflash,format=raw,unit=1,file={vars_fd}",
        "-chardev", f"socket,id=chrtpm,path={sock}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0",
        "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{os.path.join(VM, 'esp')}",
        "-device", "virtio-blk-pci,drive=esp",
        "-virtfs", "local,path=/usr,mount_tag=usr,security_model=none,readonly=on",
        "-virtfs", f"local,path={os.path.join(RAIZ, 'signet')},mount_tag=signet,security_model=none,readonly=on",
        "-virtfs", f"local,path={comp},mount_tag=salida,security_model=none",
        "-audiodev", f"wav,id=snd0,path={os.path.join(comp, 'altavoces.wav')}",
        "-device", "intel-hda", "-device", "hda-output,audiodev=snd0",
        "-display", "none", "-serial", "stdio", "-monitor", "none", "-nic", "none",
    ]


class MokManager:
    """Recorre los menús de MokManager por la consola serie, en orden."""

    def __init__(self, clave):
        self.clave = clave
        self.paso = 0
        self.pasos = [
            (b"Press any key to perform MOK management", [INTRO]),
            (b"Enroll MOK", [ABAJO, INTRO]),           # menú principal
            (b"View key 0", [ABAJO, INTRO]),           # [Enroll MOK] -> Continue
            (b"Enroll the key(s)?", [ABAJO, INTRO]),   # No -> Yes
            (b"Password:", None),                      # la contraseña de mokutil
            (b"Reboot", [INTRO]),
        ]

    def mirar(self, texto):
        """Devuelve las teclas a enviar si el texto acumulado completa un paso."""
        if self.clave is None or self.paso >= len(self.pasos):
            return None
        patron, teclas = self.pasos[self.paso]
        if patron not in texto:
            return None
        self.paso += 1
        print(f"\n[consola] MokManager: paso {self.paso} («{patron.decode()}»)", flush=True)
        return teclas if teclas is not None else [self.clave.encode() + INTRO]


def reparar_wav(ruta):
    """QEMU no rellena los tamaños de la cabecera si la VM se apaga de golpe."""
    if not os.path.exists(ruta) or os.path.getsize(ruta) < 44:
        return
    tam = os.path.getsize(ruta)
    with open(ruta, "r+b") as f:
        cab = f.read(44)
        if cab[:4] == b"RIFF" and cab[36:40] == b"data":
            f.seek(4)
            f.write((tam - 8).to_bytes(4, "little"))
            f.seek(40)
            f.write((tam - 44).to_bytes(4, "little"))


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--uki", help="UKI que carga shim en este arranque "
                   "(por defecto, la que dejó construir.sh)")
    p.add_argument("--instalacion", action="store_true",
                   help="arrancar con el GRUB y el kernel de Canonical (sin UKI), "
                   "como un instalador: sirve antes de registrar la MOK")
    p.add_argument("--sin-secureboot", action="store_true",
                   help="variables de firmware sin claves (Secure Boot desactivado)")
    p.add_argument("--vars", help="archivo de variables de firmware en estado/")
    p.add_argument("--clave-mok", help="contraseña para MokManager si aparece")
    p.add_argument("--tiempo", type=int, default=300)
    p.add_argument("--tpm", default="tpm",
                   help="estado de swtpm en estado/ (otro dispositivo: otro TPM)")
    p.add_argument("--compartido", default=os.path.join(VM, "compartido"),
                   help="carpeta compartida (otro dispositivo: otra carpeta)")
    p.add_argument("--registro")
    a = p.parse_args()
    a.tiempo = int(a.tiempo * ESCALA)
    if not a.registro:
        a.registro = os.path.join(a.compartido, "consola.log")
    if not a.vars:
        a.vars = "OVMF_VARS_sin_secureboot.fd" if a.sin_secureboot else "OVMF_VARS.fd"

    esp = os.path.join(VM, "esp")
    uki = os.path.join(esp, "EFI", "BOOT", "grubx64.efi")
    guardada = uki + ".guardada"
    temporales = []
    if a.uki or a.instalacion:
        shutil.copy(uki, guardada)
    if a.uki:
        shutil.copy(a.uki, uki)
    if a.instalacion:
        # GRUB de Canonical (de confianza para shim sin MOK) + el mismo initramfs.
        shutil.copy("/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed", uki)
        shutil.copy(os.path.join(VM, "construccion", "initrd.img"), os.path.join(esp, "initrd.img"))
        for d in ("BOOT", "ubuntu"):
            os.makedirs(os.path.join(esp, "EFI", d), exist_ok=True)
            with open(os.path.join(esp, "EFI", d, "grub.cfg"), "w") as f:
                f.write("set timeout=0\nmenuentry instalacion {\n"
                        "  linux /vmlinuz console=ttyS0,115200 loglevel=4 lockdown=confidentiality\n"
                        "  initrd /initrd.img\n}\n")
            temporales.append(os.path.join(esp, "EFI", d, "grub.cfg"))
        temporales += [os.path.join(esp, "initrd.img"), os.path.join(esp, "EFI", "ubuntu")]
    try:
        for intento in range(4):
            r = arrancar(a)
            if r is True:
                break
            causa = ("el firmware no ha medido el arranque en el TPM" if r == "sin_medidas"
                     else "QEMU no da señales de vida")
            print(f"\n[consola] {causa}: reintento ({intento + 1})", flush=True)
        else:
            sys.exit(5)
    finally:
        if a.uki or a.instalacion:
            shutil.move(guardada, uki)
        for t in temporales:
            if os.path.isdir(t):
                shutil.rmtree(t, ignore_errors=True)
            elif os.path.exists(t):
                os.unlink(t)


def arrancar(a):
    """Un arranque completo. Devuelve False si QEMU no llega a decir nada."""
    estado = os.path.join(VM, "estado")
    tpm, sock = _swtpm(estado, a.tpm)
    qemu = subprocess.Popen(_qemu(a, sock), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    mok = MokManager(a.clave_mok)
    pendiente, ventana, ultimo = [], b"", time.time()
    fin = time.time() + a.tiempo
    vivo = parado = sin_medidas = False
    with open(a.registro, "wb") as log:
        while qemu.poll() is None and time.time() < fin:
            listos, _, _ = select.select([qemu.stdout], [], [], 0.2)
            if listos:
                datos = os.read(qemu.stdout.fileno(), 65536)
                if not datos:
                    break
                vivo = True
                log.write(datos)
                limpio = ANSI.sub(b"", datos)
                sys.stdout.buffer.write(limpio)
                sys.stdout.flush()
                ventana = (ventana + limpio)[-4000:]
                ultimo = time.time()
                teclas = mok.mirar(ventana)
                if teclas:
                    pendiente.extend(teclas)
                    ventana = b""
                if b"signet-vm: arranque sin medidas" in ventana:
                    sin_medidas = True
                if b"reboot: Power down" in ventana:
                    # El kernel se ha apagado, pero QEMU no siempre sale solo.
                    time.sleep(1)
                    qemu.kill()
                    parado = True
                    break
                if RECHAZO_SHIM.search(ventana):
                    time.sleep(2)
                    print("\n[consola] shim se niega a arrancar la UKI: no está firmada "
                          "con una clave de confianza", flush=True)
                    qemu.kill()
                    parado = True
                    break
            # Las teclas se envían cuando la pantalla deja de redibujarse.
            # La cuenta atrás de MokManager redibuja la pantalla cada segundo: la
            # primera tecla va enseguida; las demás, con la pantalla quieta.
            # La primera no se escala: con la cuenta atrás redibujando cada
            # segundo, una espera de 1 s no llegaría nunca.
            espera = 0.5 if mok.paso <= 1 else 2.0 * ESCALA
            if pendiente and time.time() - ultimo > espera:
                qemu.stdin.write(pendiente.pop(0))
                qemu.stdin.flush()
                ultimo = time.time()
            if not vivo and time.time() - ultimo > 30 * ESCALA:
                break
    if qemu.poll() is None:
        if vivo and not parado:
            print(f"\n[consola] tiempo agotado ({a.tiempo} s): apago la VM", flush=True)
        qemu.kill()
    qemu.wait()
    tpm.terminate()
    tpm.wait()
    if not vivo:
        return False
    if sin_medidas:
        return "sin_medidas"
    reparar_wav(os.path.join(a.compartido, "altavoces.wav"))
    if a.clave_mok is not None and mok.paso < len(mok.pasos):
        print(f"\n[consola] MokManager se quedó en el paso {mok.paso + 1}", flush=True)
        sys.exit(4)
    return True


if __name__ == "__main__":
    main()
