# N1 en QEMU: TrustZone con OP-TEE

Prototipo del nivel N1, en el que la clave y el audio en claro solo existen en
el mundo seguro. QEMU emula una placa ARM64 (`virt,secure=on`) con:

- **TF-A** v2.16.0 (BL1, BL2 y BL31);
- **OP-TEE** 4.11.0 como sistema operativo seguro (BL32);
- **U-Boot** de Ubuntu (BL33);
- **Linux** 7.3.6 en el mundo normal, con un initramfs de busybox.

| Pieza | Papel |
|---|---|
| `ta/signet_ta.c` | La aplicación segura (TA). Crea y guarda la clave del dispositivo en el almacenamiento seguro, desenvuelve la licencia (RSA-OAEP con la etiqueta de las reglas), descifra cada trama (AES-GCM), pone la marca y saca el audio por el «DAC» |
| `cliente/signet_n1.c` | El cliente del mundo normal. Solo transporta la licencia, las reglas y las tramas cifradas |
| `vm/construir.sh` | Compila OP-TEE, TF-A, las TA, el cliente y el initramfs, y monta `flash.bin` |
| `vm/arrancar.py` | Arranca QEMU, guía a U-Boot y guarda la UART segura en `compartido/uart_segura.log` |
| `vm/dac.py` | Convierte las líneas `SIGNET-PCM:` de la UART segura en `altavoces.wav` |
| `vm/parches/optee_os-rndr.patch` | Siembra el generador de OP-TEE con RNDRRS (véase abajo). `construir.sh` lo aplica |
| `demo_vm.sh` | La demostración completa |

La TA reutiliza la marca de agua (`n2/modulo/signet_marca.c`) y el cálculo del
ID (`signet_id.c`) de N2, así que la marca la detecta el mismo
`python3 -m signet detectar`.

## Preparar

Paquetes de Ubuntu (67 MB):

```bash
sudo apt-get install qemu-system-arm gcc-aarch64-linux-gnu python3-pyelftools device-tree-compiler u-boot-qemu bison
```

Las fuentes van en `n1/fuentes`:

- clones superficiales de TF-A v2.16.0 (con el submódulo `contrib/dtc`),
  optee_os 4.11.0 y optee_client 4.11.0;
- `linux-7.3.6.tar.xz` de kernel.org, comprobado con `sha256sums.asc`;
- el paquete `busybox-static` arm64 de ports.ubuntu.com, comprobado con el
  SHA-512 del índice.

El kernel es el defconfig de arm64 con `TEE`, `OPTEE` y 9p incluidos y sin
módulos. Se compila así:

```bash
cd n1/fuentes/linux-7.3.6 && ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- make O=../../construccion/linux -j$(nproc) Image
```

Después:

```bash
n1/vm/construir.sh
```

```bash
n1/demo_vm.sh
```

## Generador de números aleatorios

En QEMU, OP-TEE siembra por defecto su generador con el reloj del arranque
(`__plat_init_soft_prng`, solo con `CFG_INSECURE`), que se repite de un
arranque a otro: dos aprovisionamientos desde cero llegaron a dar la misma
clave de dispositivo. El parche `vm/parches/optee_os-rndr.patch` lo siembra con
la instrucción RNDRRS (FEAT_RNG, Armv8.5), que en QEMU saca la entropía del
anfitrión y en un chip real de su generador físico. Si la CPU no tiene
FEAT_RNG, OP-TEE se para en lugar de crear claves predecibles. Por eso la VM
usa `-cpu max` (el Cortex-A57 no tiene RNDR).

Comprobado: tres aprovisionamientos desde cero dan tres claves distintas, y
con `-cpu cortex-a57` OP-TEE se niega a arrancar.

## Qué se demuestra y qué no

Se demuestra:

- El Linux del mundo normal, aunque root mande en él (sin Secure Boot ni
  lockdown), solo ve datos cifrados.
- No puede leer la memoria segura ni la UART del «DAC».
- No puede hacer pasar una trama o unas reglas modificadas.
- No puede cargar una TA modificada que no esté firmada por la fundación.
  OP-TEE se compila con la clave pública de la fundación (`TA_PUBLIC_KEY`),
  no con la clave de pruebas del repositorio.

No se demuestra (es emulación):

- **Clave del chip (HUK).** En QEMU es fija y la misma para todas las VM.
  Copiar el almacenamiento seguro a otra VM con el mismo OP-TEE funcionaría;
  en un chip real la HUK va grabada en fusibles y es única.
- **Salida de audio.** La «salida de audio segura» es la UART segura, porque
  QEMU no tiene audio en el mundo seguro. En un SoC real sería la interfaz
  I2S/SAI asignada al mundo seguro (TZPC), seguida del conversor.
- **Arranque seguro.** No hay arranque seguro del firmware (en hardware real,
  la ROM verifica TF-A y OP-TEE) ni atestación.
- **Adopción.** En los móviles comerciales el TEE es cerrado (Qualcomm,
  Trustonic…): no se puede instalar una TA propia sin la firma del fabricante,
  como pasa con Widevine L1. OP-TEE es abierto en placas y en algunos coches.
