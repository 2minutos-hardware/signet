# VM de pruebas de N2

Una VM con QEMU, OVMF y Secure Boot (claves de Microsoft), shim firmado de
Ubuntu que arranca una **UKI** (kernel, initramfs y línea de órdenes en un solo
EFI), el mismo kernel que el anfitrión y swtpm como TPM. No descarga nada: todo
sale de paquetes de Ubuntu.

## Preparar (una vez)

```bash
sudo apt-get install systemd-boot-efi systemd-ukify
```

```bash
sudo install -m 644 /boot/vmlinuz-$(uname -r) n2/vm/esp/vmlinuz
```

```bash
n2/vm/construir.sh
```

`construir.sh` hace esto:

- **Claves:** crea las de `claves/`, que no se comparten con la VM.
  - **Fundación:** firma `signet.ko` y la UKI para Secure Boot y se registra
    como MOK. Lleva solo el EKU `codeSigning`: con el EKU «solo módulos»,
    shim no arranca lo que firma.
  - **Autoridad:** hace de distribución y firma el estado `enter-initrd` del
    PCR 11 de cada UKI válida. Su clave pública va compilada en `signet.ko`.
- **Compilación:** compila y firma `signet.ko`, `signet-arranque` y la
  herramienta de ataque (`prueba_nucleo`, que se deja en `compartido/`).
- **initramfs:** lo monta con busybox; es reproducible.
- **UKI:** monta con `ukify` la UKI de la versión `VERSION` (por defecto, 1)
  y la deja como `esp/EFI/BOOT/grubx64.efi`, que es lo que carga shim. Monta
  también las UKI de los ataques: `uki_integrity.efi` y `uki_sin_firmar.efi`.

Para simular una actualización:

```bash
VERSION=2 n2/vm/construir.sh
```

## Demostración completa

```bash
n2/demo_vm.sh
```

Empieza desde cero, con firmware y TPM nuevos, y hace unos doce arranques
(unos 25 minutos):

1. registra la MOK, pasando por MokManager con el puerto serie;
2. aprovisiona el dispositivo y vende un estreno;
3. lo reproduce con la UKI v1 y prueba los ataques desde dentro;
4. **se actualiza a la UKI v2 sin perder la compra**;
5. prueba los ataques que alteran el arranque.

## Piezas

| Archivo | Papel |
|---|---|
| `consola.py` | Arranca QEMU y swtpm, muestra la consola serie, maneja MokManager, detecta cuándo shim rechaza la UKI y repara la cabecera de `altavoces.wav` |
| `tareas/*.sh` | Lo que hace la VM en cada arranque, después de la fase de arranque. Se copia a `compartido/tarea.sh` |
| `compartido/` | Carpeta compartida de lectura y escritura (9p): dispositivo, canción y `altavoces.wav`. Si existe `compartido/aprovisionar`, el initramfs aprovisiona |
| `estado/` | Variables de OVMF (con la MOK registrada) y estado de swtpm. Un swtpm nuevo sale «de fábrica» (`n2/fabricar_tpm.sh`): EK P-256 con certificado del fabricante de pruebas, que es la raíz que lleva `signet.ko` |

El `init` del initramfs:

1. carga los módulos y monta por 9p `/usr` del anfitrión (solo lectura),
   `/app/signet` y `/salida`;
2. **antes de nada más**, carga `signet.ko` y ejecuta `signet-arranque`:
   `enter-initrd`, cargar S o aprovisionar, y cerrar la fase siempre;
3. ejecuta `/salida/tarea.sh` y apaga.

Un arranque suelto:

```bash
cp n2/vm/tareas/reproducir.sh n2/vm/compartido/tarea.sh
```

```bash
python3 n2/vm/consola.py
```

Opciones de `consola.py`:

- `--uki ARCHIVO.efi`: otra UKI solo en este arranque.
- `--instalacion`: arrancar con el GRUB y el kernel de Canonical (sin UKI),
  como un instalador. Hace falta antes de registrar la MOK, porque sin ella
  shim no arranca nuestra UKI.
- `--sin-secureboot`: variables de firmware sin claves.
- `--vars OTRO.fd`: otra copia de las variables de firmware.
- `--clave-mok CONTRASEÑA`: para pasar por MokManager.

## Avisos

- Para pasar por MokManager, `consola.py` envía teclas al ver ciertos textos
  de shim 15.x. Con otra versión de shim los menús podrían ser distintos.
- QEMU a veces no sale solo tras «Power down», o no arranca a la primera.
  `consola.py` lo mata o lo reintenta.
- En el arranque de instalación, el reinicio que sigue a MokManager a veces se
  queda parado hasta el tiempo límite. La MOK queda registrada igualmente.
- A veces el firmware de la VM arranca sin poder usar el TPM (una carrera
  entre QEMU y swtpm) y nada queda medido. El módulo lo detecta (PCR 7, 11 o
  14 a cero) y no aprovisiona ni carga; el initramfs apaga y `consola.py`
  repite el arranque. Véase `FASE2.md`.
