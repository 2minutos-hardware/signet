# Fase 2 (nivel N2): diseño

Estado: **funciona en la VM con Secure Boot, arrancando shim → UKI**.
`signet.ko`, firmado con la MOK de la fundación, aprovisiona el dispositivo y
reproduce un estreno N2 por la tarjeta HDA con la marca del dispositivo. **Una
actualización (UKI nueva) no hace perder las compras**, gracias a
`PolicyAuthorize`, y los ataques fallan. Demostración: `n2/demo_vm.sh` (véase
`n2/vm/LEEME.md`). Lee antes `CONTEXTO.md` y `LEEME.md`.

## Qué hay hecho

| Archivo | Papel |
|---|---|
| `n2/modulo/signet_tpm.c` | Núcleo TPM portable: órdenes TPM 2.0 serializadas a mano y sesiones propias con sal ECDH contra la EK (comprobada con su certificado) y cifrado de parámetros AES-128-CFB |
| `n2/modulo/signet_marca.c` | Marca de agua en aritmética entera, con la misma secuencia que `signet/marca.py` |
| `n2/modulo/signet_mod.c` | El driver: `/dev/signet`, `ioctl`, AES-256-GCM por trama y salida directa a ALSA |
| `n2/modulo/signet_plat_kernel.c` | SHA-256, HMAC y AES de `lib/crypto`, ECDH con kpp, `tpm_transmit_cmd` y la cadena del certificado de la EK con los anillos de claves del kernel |
| `n2/modulo/signet_uapi.h`, `signet_config.h` | Interfaz con el espacio de usuario; PCR y formato de reglas fijos |
| `n2/modulo/generar_autoridad.py` | Genera `signet_autoridad.h`: la clave pública de la autoridad, compilada en el módulo |
| `n2/modulo/generar_raices.py` | Genera `signet_raices.h`: las raíces de los fabricantes de TPM de confianza, compiladas en el módulo |
| `n2/fabricar_tpm.sh` | «Fabrica» un swtpm como un fabricante real: EK P-256 con certificado en NV `0x01C0000A` e intermedio en `0x01C00100`, firmados por la CA de pruebas de `n2/vm/claves/fabricante_tpm/` |
| `n2/arranque/signet_arranque.c` | Lo que hace el initramfs (C estático): marca `enter-initrd`; carga S con la aprobación local de esta UKI (o aprovisiona); convierte las aprobaciones nuevas de la autoridad; aplica la revocación; y cierra siempre la fase. Con el sistema arrancado, `convertir` aprueba una UKI antes de reiniciar con ella |
| `n2/firmar_estado.py` | La autoridad: aprueba UKI (su PCR 11 en `enter-initrd`, calculado con `systemd-measure`, y un número de versión) y revoca versiones antiguas. Aprobaciones y revocaciones son genéricas, iguales para todos los dispositivos |
| `n2/pruebas/` | El mismo núcleo en espacio de usuario (OpenSSL y socket a swtpm o `/dev/tpmrm0`) y `prueba_nucleo.sh` |
| `signet/n2.py` y órdenes `n2-*` | Cliente de `/dev/signet`: `n2-arrancar`, `n2-dispositivo`, `n2-reproducir`, `n2-estado`, `n2-aprovisionar` |

Cambios en el formato (v0.2, también para N3): la licencia lleva como etiqueta
OAEP el resumen de las reglas, y la marca usa la secuencia SHA-256 en modo
contador. `demo.sh` (N3) sigue pasando entero.

`n2/pruebas/prueba_nucleo.sh` comprueba contra swtpm, sin kernel:

- el ID del dispositivo calculado en C coincide con el de Python;
- la clave desenvuelta en un arranque con la UKI v1 es la del HSM;
- **tras «actualizar» a la UKI v2, con el mismo O y la misma D, la clave sigue
  saliendo**;
- después de cerrar la fase, S no se desprecinta (`0x1c4`);
- una UKI no aprobada con una firma antigua falla (`0x1c4`), y una firma del
  atacante también (`0x2db`);
- si la autoridad firmara el estado posterior al cierre, S volvería a abrirse:
  por eso solo se firma `enter-initrd`;
- con tpm2-tools, el atacante carga D pero sin S no la puede usar (`0x9a2`);
- si se rebaja el nivel mínimo en las reglas, el TPM no abre la licencia
  (`0x084`);
- la marca hecha en C la detecta Python tras la grabación simulada (z ≈ 13,6
  frente a ≈ 5,4 con otro ID; umbral 10);
- un TPM sin certificado de la EK, uno certificado por un fabricante que no
  está entre las raíces y uno con alguien interpuesto en el bus que cambia la
  EK por una clave suya se rechazan, cada uno con su motivo; el mismo TPM sin
  nadie en medio aprovisiona.

Lo que esta prueba **no** cubre, porque es código del kernel: ECDH con kpp,
`tpm_transmit_cmd`, la salida ALSA, AES-GCM con la API crypto y el lockdown.
Eso se prueba en la VM.

## Objetivo

Un módulo de kernel (`signet.ko`), el mismo en todas las máquinas, que
descifra de forma distinta en cada una porque depende de un secreto que solo
guarda su TPM, y que envía el audio descifrado directamente a la tarjeta de
sonido. El audio en claro y la clave de la canción no deben llegar nunca al
espacio de usuario.

## Requisitos apuntados (no negociables)

1. **Órdenes al TPM cifradas.** Usar sesiones HMAC con cifrado de parámetros
   para que no se pueda espiar la clave en el bus del TPM. El kernel lo
   soporta desde la 6.10 con `CONFIG_TCG_TPM2_HMAC`.
   - **Decisión: el módulo usa sus propias sesiones**, no las del kernel. El
     kernel de Ubuntu (7.3.0-11) trae `CONFIG_TCG_TPM2_HMAC` desactivado, y
     además las sesiones del kernel no sirven para desprecintar con política
     PCR. Las propias funcionan con cualquier kernel de distribución.
   - Todas son sesiones con sal (ECDH P-256 contra la EK del TPM) y cifrado
     de parámetros. S viaja cifrado al crear D y el objeto sellado. Las
     respuestas de Unseal y RSA_Decrypt, es decir, S y la clave de la canción,
     viajan cifradas. D se autoriza con un HMAC sobre S, que nunca va en claro.
   - Se comprueba el HMAC de cada respuesta, y la EK se comprueba con su
     certificado (véase «Autenticidad del TPM»), así que tampoco un atacante
     **activo** en el bus puede suplantar al TPM.
2. **La clave de la canción no sale nunca del kernel.** El reproductor solo
   envía el archivo cifrado (cabecera, licencia y tramas). El módulo devuelve
   como mucho un estado («sonando», «rechazado» y el motivo). Ningún `ioctl`,
   `read` ni archivo de `/dev`, `/proc` o `/sys` expone la clave ni el audio
   en claro.

## Problema encontrado: el espacio de usuario puede saltarse el módulo

Con el diseño de la fase 1, la clave del dispositivo solo exige que los PCR
coincidan. En un sistema N2 en buen estado los PCR **sí** coinciden, así que
cualquier proceso con acceso a `/dev/tpmrm0` (root o el grupo `tss`) puede
pedir al TPM que desenvuelva la licencia con `tpm2_rsadecrypt` y obtener la
clave en claro sin pasar por el módulo. Que el módulo esté en el kernel no
sirve de nada si el TPM obedece igual al espacio de usuario.

Propuesta: **un secreto del módulo y un PCR que se «cierra» al arrancar**.

- Al aprovisionar, el módulo genera dentro del kernel un secreto S y crea la
  clave del dispositivo D con `authValue = S`. Sin S, D no se puede usar
  aunque los PCR coincidan.
- S se guarda sellado en el TPM con política PCR: 7 (Secure Boot), 14 (lista
  MOK de shim), 8 y 9 (línea de órdenes, kernel e initramfs medidos por GRUB)
  y un PCR de «fase» (por ejemplo, el 15) con su valor inicial.
- En cada arranque, el módulo desprecinta S muy pronto (desde el initramfs) y
  enseguida extiende el PCR de fase. A partir de ahí S ya no se puede volver
  a desprecintar hasta reiniciar, y solo existe en la memoria del kernel.
- El PCR de fase no puede ser el 23 que usa la demo: el 16 y el 23 se pueden
  reiniciar desde el espacio de usuario (locality 0). Tiene que ser uno del
  0 al 15 que no use otra cosa.
- Lo que corre antes del cierre (kernel e initramfs) tiene que estar medido;
  por eso entran los PCR 8 y 9. Cada actualización del kernel invalidaría S:
  es la misma limitación de «PCR exactos sin `PolicyAuthorize`» de la fase 1.

**Actualizado:** los PCR 8, 9 y 15 se sustituyeron por una UKI medida en el
PCR 11 y `PolicyAuthorize` (véase «Arranque con UKI y `PolicyAuthorize`»).
El secreto S y la clave D siguen igual.

## Otros hallazgos que corrigen el diseño de CONTEXTO.md

- **Lockdown en modo `confidentiality`, no `integrity`.** Ubuntu con Secure
  Boot activa `integrity` (es lo que tiene ahora la máquina de desarrollo).
  En ese modo root aún puede leer memoria del kernel con
  `bpf_probe_read_kernel` o kprobes y sacar la clave. El módulo debe
  comprobar `security_locked_down(LOCKDOWN_BPF_READ_KERNEL)` y, si no hay
  `confidentiality`, declararse N3 y rechazar los lanzamientos que exigen N2.
- **Registrar una MOK cambia el PCR 14, no el 7.** shim mide la lista MOK en
  el PCR 14; el PCR 7 solo cambia si una MOK verifica algo del arranque. Para
  que «registrar una MOK y firmar un módulo modificado» no sirva, hay que
  sellar también al PCR 14.
- **Las reglas deben ir ligadas a la licencia.** Hoy un reproductor
  modificado podría cambiar `nivel_minimo` en la cabecera. Propuesta: usar como
  etiqueta OAEP de la licencia un resumen de las reglas. El TPM solo
  desenvuelve la clave si las reglas que pasa el módulo son las que puso la
  tienda (la etiqueta debe acabar en byte cero y caber en 34 bytes).
- **La marca de agua se hace en el kernel**, con aritmética entera, y el ID se
  calcula a partir de la clave pública que el TPM ha cargado de verdad. Así el
  reproductor no puede poner el ID de otro. La secuencia pseudoaleatoria pasa
  a generarse con SHA-256 en modo contador, que se puede reproducir igual en C
  y en Python. N3 usará la misma.
- **Salidas permitidas:** lista blanca por `card->driver` (por ejemplo
  `HDA-Intel` y `USB-Audio`; nunca `Loopback`). El módulo comprueba que el
  nodo de `/dev/snd` es de verdad un PCM de reproducción de ALSA
  (`snd_lookup_minor_data`).

## Problemas abiertos

- **Bluetooth:** en Linux el audio Bluetooth se codifica en espacio de usuario
  (PipeWire y BlueZ), así que con N2 no se puede enviar sin audio en claro
  fuera del kernel. Choca con la decisión de permitir Bluetooth: quedaría
  solo para N1 (auriculares con chip seguro) o para lanzamientos N3.
- **PipeWire ocupa la tarjeta:** en un escritorio el servidor de sonido tiene
  el dispositivo abierto y el módulo no puede abrirlo a la vez. En la VM no
  hay PipeWire. Para escritorios habría que integrarlo en el driver o en el
  servidor de sonido.

## Autenticidad del TPM (EK con certificado)

Antes, la sal de las sesiones iba cifrada para la clave primaria que devolvía
el TPM, sin comprobar de dónde salía. Alguien interpuesto en el bus podía
contestar con una clave suya, descifrar la sal y, con ella, S al desprecintar.
Ahora:

1. El módulo crea la EK ECC P-256 con la plantilla estándar del TCG (L-2) en
   la jerarquía de endorsement.
2. Lee su certificado del índice NV `0x01C0000A` y los intermedios que haya
   desde `0x01C00100` (así lo guarda, por ejemplo, Pluton: EK, intermedio del
   dispositivo en NV, y por encima el intermedio de AMD y la raíz de
   Microsoft, que no están en el TPM).
3. Comprueba la cadena hasta una raíz compilada en el módulo
   (`signet_raices.h`) con el analizador X.509 del kernel: un anillo de claves
   con las raíces y otro restringido con `key_or_keyring:<raíces>:chain`, como
   haría `keyctl restrict_keyring`. Si el certificado de la EK entra, la
   cadena es buena.
4. Exige que la clave del certificado sea la EK que ha dado el TPM.

La sal va siempre para esa EK; en cada sesión el módulo la vuelve a crear y
comprueba que es la misma. Se carga solo para abrir la sesión y se vacía
enseguida, porque el TPM tiene tres huecos para objetos y desprecintar ya usa
la primaria, O y K. Un atacante no puede poner su clave (no coincide con el
certificado) ni usar otro TPM auténtico suyo: la EK es restringida y un TPM
no hace ECDH con ella a petición, así que no hay forma de sacar la sal.

El módulo guarda la EK comprobada para el resto del arranque (la primera vez
es en el initramfs). Sin certificado, con una cadena que no llega a una raíz
o con una EK distinta, se niega con un motivo claro.

- **ECDSA en el initramfs:** las cadenas de EK suelen ir firmadas con ECDSA,
  que en Ubuntu es un módulo (`ecdsa_generic`). El kernel lo pide solo con
  modprobe, pero un initramfs que carga módulos con `insmod`, como el de la
  VM, tiene que incluirlo antes de `signet.ko` (también va declarado con
  `MODULE_SOFTDEP`). Sin él, la cadena no se puede comprobar y el módulo no
  aprovisiona.
- **Intermedios en NV:** el módulo pregunta al TPM qué índices hay a partir
  de `0x01C00100` (GetCapability) y lee solo esos, hasta cuatro.
- **Raíces:** en las pruebas, la del fabricante de pruebas. En un equipo real
  serían las de Infineon, Nuvoton, STMicroelectronics, Intel, AMD,
  Microsoft (Pluton)… Es una decisión de quien compila el módulo.
- **swtpm:** `swtpm_setup` solo certifica una EK RSA y una ECC P-384
  (`0x01C00016`), no la P-256 estándar. `n2/fabricar_tpm.sh` hace lo que haría
  la fábrica: crea la EK P-256, pide su certificado a `swtpm_localca` con
  nuestra CA y lo escribe en `0x01C0000A` con la jerarquía de plataforma,
  junto con el intermedio en `0x01C00100`.
- **Este portátil (Pluton):** la cadena es EK (`0x01C0000A`) → intermedio del
  dispositivo (`0x01C00100`) → intermedio de AMD → Microsoft Pluton Policy
  CA A → Microsoft Pluton Root CA 2021. Los dos del medio no están en el TPM:
  se descargan de la dirección que da cada certificado y van en
  `n2/raices_tpm/` (véase su LEEME). El módulo los recibe de disco
  (`SIGNET_IOC_INTERMEDIOS`; `signet-arranque` los lee de
  `/etc/signet/intermedios_tpm/`) y los comprueba con el resto de la cadena:
  no hace falta fiarse de ellos.
- **Prueba en el TPM de verdad:** `n2/pruebas/prueba_tpm_real.sh` pasa el
  núcleo por el Pluton de este portátil: la EK con su cadena hasta la raíz de
  Microsoft, aprovisionar (unos 10 s, por las dos claves RSA), desprecintar,
  abrir la licencia (la clave es la del HSM), revocar con el contador NV de
  verdad y los ataques (fase cerrada, versión revocada, reglas rebajadas y los
  tres del bus). Usa el PCR 23 en lugar del 11 (se puede reiniciar, así se
  simulan los arranques) y deja el TPM como estaba: borra el contador y pone
  el PCR 23 a cero.
- **Lecturas:** los PCR y el contador también se leen con sesiones con sal
  para la EK, así que sus respuestas van autenticadas por HMAC.

## Interfaz del módulo

`/dev/signet` (dispositivo misc). Todo lo que pasa por aquí es público o va
cifrado por el TPM; S y la clave de la canción nunca salen del kernel.

- `ioctl ESTADO`: nivel efectivo (N2 o N3), si S está cargado y con qué
  versión, si la fase está cerrada, si faltan medidas del arranque, el ID del
  dispositivo de la canción abierta y el motivo de la última operación.
- Fase de arranque, solo antes del cierre y como root:
  - `ioctl ENTRAR` marca `enter-initrd` en el PCR 11 y comprueba que el
    firmware haya medido el arranque.
  - `ioctl APROVISIONAR` crea C, D, K y O y devuelve sus blobs.
  - `ioctl CARGAR` desprecinta S con una aprobación local.
  - `ioctl CERRAR` marca `leave-initrd`.
- Actualizaciones, con S cargado y como root:
  - `ioctl CONVERTIR` comprueba una aprobación de la autoridad y devuelve la
    aprobación local.
  - `ioctl REVOCAR` sube el contador NV, solo desde un arranque con versión
    igual o posterior a la revocada.
- Reproducir:
  - `ioctl ABRIR` recibe las reglas, la licencia, los blobs de D y la tarjeta
    de destino; desenvuelve la clave por dentro y abre el PCM.
  - `write` recibe una trama cifrada por llamada, que se descifra con
    AES-256-GCM, se marca y se escribe en la tarjeta.
  - `close` vacía la cola, cierra el PCM y borra la clave.

## Resultados en la VM

Comprobado en la VM (Secure Boot, lockdown `confidentiality`, swtpm, HDA de
QEMU):

- `signet.ko` no carga hasta que la MOK de la fundación está registrada
  («Key was rejected by service»).
- Dentro del kernel funcionan ECDH con kpp, `tpm_transmit_cmd`, las sesiones
  cifradas, AES-GCM y la salida ALSA.
- El estreno N2 suena. Lo que llega a los «altavoces» coincide muestra a
  muestra con el original más la marca: z ≈ 318, y ≈ 121 tras la grabación
  analógica simulada, frente a ≈ 4 en el original (con la marca v1; la v2
  se describe más abajo).
- Ataques desde dentro que fallan:
  - `tpm2_unseal` de S tras el cierre;
  - `tpm2_rsadecrypt` con D sin S;
  - leer `/proc/kcore` y `/dev/mem`;
  - una trama modificada (AES-GCM);
  - rebajar el nivel en las reglas (etiqueta OAEP);
  - salida por `snd-aloop`;
  - un `signet.ko` modificado. Al recargar el original, S ya no se recupera
    en ese arranque.

## Arranque con UKI y `PolicyAuthorize` (implementado)

Diseño:

- **Arranque:** shim carga una **UKI** (`ukify`: kernel, initramfs y línea de
  órdenes con `lockdown=confidentiality`), firmada para Secure Boot por la
  fundación (MOK). No hay GRUB.
- **Medidas:** `systemd-stub` mide la UKI en el PCR 11. `signet-arranque`
  marca `enter-initrd` al empezar el initramfs y `leave-initrd` al cerrar, con
  las mismas cadenas que `systemd-pcrphase`.
- **Dos claves con dos papeles:** la **fundación** firma para Secure Boot
  (`signet.ko` y la UKI). La **autoridad** (la distribución) aprueba UKI y
  revoca versiones antiguas. Su clave pública va compilada en el módulo.
- **Aprobaciones genéricas, iguales para todos los dispositivos:** «la UKI que
  deja este PCR 11 en `enter-initrd` está aprobada, versión r» y «revocado
  todo lo anterior a la versión F» (`n2/firmar_estado.py`; el PCR 11 se
  calcula con `systemd-measure`).
- **El dispositivo las convierte en locales.** Cada dispositivo tiene un
  contador NV de revocación C y una clave de firma K, ambos con authValue S.
  El módulo comprueba la firma de la autoridad con el TPM y firma con K la
  política «PCR 11 = p **y** C ≤ base + r». La base es el valor de C al
  aprovisionar, sellada junto a S.
- **Política de O:** `PolicyAuthorize(K)` más `PolicyPCR(7, 14)` con su valor
  fijo. Al arrancar, el módulo presenta una aprobación local: `PolicyPCR(11)`
  y `PolicyNV(C ≤ umbral)`, `VerifySignature(K)`, `PolicyAuthorize`,
  `PolicyPCR(7, 14)` y `Unseal`.
- **Actualizar:** con el sistema arrancado (S en el kernel),
  `SIGNET_IOC_CONVERTIR` convierte la aprobación de la UKI nueva antes de
  reiniciar con ella.
- **Revocar:** ya arrancado con la versión nueva, `SIGNET_IOC_REVOCAR` sube C
  hasta base + F. Las aprobaciones locales anteriores dejan de valer
  (`0x126`). El módulo solo revoca desde un arranque de versión ≥ F, para
  que un arranque antiguo no pueda bloquear el nuevo.
- **Por qué funciona aunque root borre el contador:** los contadores NV del
  TPM son monótonos. Aunque se borren, el TPM los recrea con un valor ≥ que
  cualquier contador anterior, así que no hay vuelta atrás (solo bloqueo,
  que root ya puede provocar de otras formas). La base no puede ser común
  porque cada TPM empieza en un valor distinto: por eso hace falta la
  conversión local, como en `canonical/secboot`.

Resultados de `n2/demo_vm.sh`, con firmware y TPM nuevos:

| Paso | Resultado |
|---|---|
| Arranque de instalación (GRUB y kernel de Canonical) | Registra la MOK; `signet.ko` no carga antes |
| UKI v1 | Aprovisiona, desprecinta S, suena con la marca (marca v1: z ≈ 314, y ≈ 118 tras la grabación analógica simulada) |
| **Actualización a la UKI v2** (otro initramfs y otro PCR 11) | Con la v1 el sistema convierte la aprobación de la v2. Al arrancar con la v2, **S se abre y la canción comprada suena, sin volver a aprovisionar**, y se aplica la revocación de la v1 |
| **Volver a la UKI v1** (aprobada y firmada, pero revocada) | `0x126`: el contador NV supera el umbral de su aprobación local |
| Ataques desde dentro | Fallan todos, como antes. Además, con la firma pública de la autoridad S no sale después del cierre (`0x1c4`) |
| UKI con `lockdown=integrity`, firmada para Secure Boot pero con el PCR 11 firmado por otra clave | `0x2db`: la firma no es de la autoridad |
| UKI sin firmar | shim no la arranca («Verification failed») |
| Sin Secure Boot | `signet.ko` no carga |
| MOK del propio dueño | El kernel acepta su `signet.ko` modificado, pero el PCR 14 cambia y S no sale (`0x99d`) |
| MOK del dueño ya registrada al instalar Signet (paso 10b, otro TPM) | El módulo no aprovisiona: la lista MOK tiene una clave que no es de la fundación |
| Control con la UKI v2 | Sigue sonando; el PCR 11 es idéntico al del paso de actualización |

Hallazgos:

- **shim rechaza binarios firmados con un certificado con el EKU
  1.3.6.1.4.1.2312.16.1.2 («solo módulos»)**, que es lo que protege a las MOK
  de DKMS. La clave que firma la UKI debe llevar solo `codeSigning`.
- **El huevo y la gallina de la MOK:** sin la MOK registrada, shim no arranca
  nuestra UKI. El primer arranque es una «instalación» con el GRUB y el kernel
  de Canonical (`consola.py --instalacion`).
- **El ticket de `VerifySignature` tiene que venir de la jerarquía owner**
  (`LoadExternal` en owner). Con la NULL no vale para `PolicyAuthorize`.
- **La autoridad no debe firmar nunca fases posteriores al cierre.** Si lo
  hiciera, S se abriría después (lo confirma `prueba_nucleo.sh`, paso 9). Si
  la autoridad fuera la clave de PCR de la distribución, que puede firmar
  varias fases, habría que usar otra.

**El fallo intermitente, explicado.** Salió tres veces: con GRUB (`0x99d`),
con la UKI v2 en su primer arranque (`0x1c4`) y en un aprovisionamiento. La
última vez los PCR impresos lo aclararon:

- en el arranque de aprovisionamiento, el PCR 14 estaba a cero, el PCR 7 era
  distinto del habitual y el PCR 11 contenía **solo** `enter-initrd` y
  `leave-initrd`;
- es decir, ni el firmware, ni shim, ni `systemd-stub` habían medido nada: el
  arranque medido había fallado (en la VM, una carrera entre QEMU y swtpm al
  arrancar), aunque luego el driver de Linux sí encontraba el TPM;
- si en un arranque así se aprovisiona, S queda sellado a un estado que no se
  repite: en un equipo real **se perderían las compras**.

Corrección, en el diseño y no solo en la VM:

- al marcar `enter-initrd`, el módulo lee los PCR 7, 11 y 14. Si alguno está
  a cero, el arranque no se ha medido: **se niega a aprovisionar**, y si no
  puede cargar S lo dice;
- `signet-arranque` cierra la fase y sale con el código 3;
- en la VM, el initramfs apaga sin ejecutar la tarea y `consola.py` repite el
  arranque.

## Pendiente

1. ~~Revocación de estados aprobados~~: hecho (contador NV, véase arriba).
   Y que no arranquen: con dbx (véase «Actualizaciones de dbx»), lo que
   exige la KEK de la plataforma.
2. ~~Usar las fases de systemd~~: hecho. Si el registro de systemd
   (`/run/log/systemd/tpm2-measure.log`) ya tiene `enter-initrd` en el PCR 11,
   `signet-arranque` usa `SIGNET_IOC_ENTRAR_SYSTEMD`: el módulo no extiende
   `enter-initrd` ni `leave-initrd` (lo hace systemd al salir del initrd), y
   no reproduce si el PCR 11 sigue como en `enter-initrd`, es decir, si nadie
   cerró la fase. En la VM se simula (pasos 12 y 13 de la demo).
3. ~~Autoaprobación al estilo de secboot~~: hecho (véase «Autoaprobación de
   UKI»).
4. ~~Subir el lockdown desde `signet-arranque`~~: hecho. Escribe
   `confidentiality` en `/sys/kernel/security/lockdown` (solo puede subir) y
   la UKI ya no lo lleva en la línea de órdenes.
5. ~~Cambios del PCR 7 por actualizaciones de `dbx`~~: hecho (véase
   «Actualizaciones de dbx»). Faltan los demás cambios del PCR 7 (db, KEK,
   política SBAT) y los del PCR 14 (lista MOK).
6. ~~Verificar la autenticidad de la clave primaria~~: hecho, con la EK y su
   certificado (véase «Autenticidad del TPM»). Los PCR y el contador se leen
   ya con sesiones con sal para la EK (el contador con autorización owner;
   PCR_Read con una sesión de auditoría), así que una respuesta falsificada
   se detecta (pasos 20 y 21 de la prueba del núcleo). Falta aceptar el
   certificado desde disco en los TPM de firmware que no lo guardan en NV.
7. ~~Generador de números aleatorios de OP-TEE en QEMU~~: hecho (véase
   `n1/LEEME.md`). OP-TEE se sembraba con el reloj del arranque; ahora, con
   RNDRRS.
8. ~~FLAC con cifrado selectivo~~: hecho (véase «FLAC» más abajo). ~~Llave
   personal y emparejamiento~~: hecho (SPEC §13).

## Actualizaciones de Secure Boot: volver a sellar sin perder las compras

O está sellado al PCR 7, que mide entre otras cosas PK, KEK, db y dbx. Cuando
llega una actualización de cualquiera de ellas (una revocación en dbx, o los
certificados nuevos de Microsoft de 2023 en db y KEK, firmadas por la clave
del nivel superior), el PCR 7 del siguiente arranque cambia y O ya no se
abre: se perderían las compras. Antes de reiniciar, con S cargado, `signet-arranque resellar`
pide al módulo un O' para el PCR 7 que habrá.

El módulo no acepta ese PCR 7 del espacio de usuario (root es el
adversario): lo calcula él (`signet_registro.c`).

1. Repite el PCR 7 con el registro de eventos del firmware que guarda el
   kernel (`chip->log`), y comprueba que da el PCR 7 real (leído con sesión
   autenticada).
2. Comprueba que la política calculada en software con los PCR 7 y 14 de
   ahora es la authPolicy de O: así se sabe que el cálculo es bueno.
3. Lee PK, KEK, db y dbx del firmware con `efivar_get_variable`. Para las
   que son distintas de las que se midieron al arrancar, repite el registro
   con su evento rehecho (SHA-256 de todo el `UEFI_VARIABLE_DATA`).
4. Crea O' con S y la base, para el PCR 7 previsto y el PCR 14 de ahora.

Root no puede inventarse un PCR 7: el firmware solo acepta db y dbx firmados
con una KEK, KEK firmada con la PK y PK firmada con la PK vieja. Al arrancar, `signet-arranque cargar` prueba O y luego O'; si
O' abre S, pasa a ser O (el anterior queda como `o_anterior`).

**En la VM:** para poder firmar actualizaciones de dbx hace falta una KEK
propia. El firmware empieza en modo de configuración, y el primer arranque
(paso 0b) escribe db y dbx de Microsoft (para que arranque el shim de
Ubuntu), nuestra KEK junto a la de Microsoft y, por último, nuestra PK
(`vm/claves_firmware.sh`, `vm/variables_ovmf.py`). En un PC real, ese papel
lo tienen el fabricante y Microsoft. En la demo, la plataforma revoca la UKI
v1 en dbx (`vm/revocar_en_dbx.sh`, con su hash Authenticode) y añade una CA
nueva a db (`vm/anadir_a_db.sh`), en el mismo arranque: el módulo vuelve a
sellar una vez para los dos cambios, el arranque con la v2 abre S con O' (así
se comprueba que el PCR 7 previsto era el bueno), y shim ya no arranca la v1.

**Lo que no se vuelve a sellar, a propósito:**

- **La lista de MOK de shim (PCR 14).** Registrar una MOK es justo lo que le
  permite a root firmar su propio kernel o módulo (paso 10 de la demo). Si
  el módulo volviera a sellar S para una lista de MOK nueva, esa defensa
  desaparecería. Con una MOK puesta por el usuario la plataforma no puede
  ser N2; al quitarla, el PCR 14 vuelve a ser el de antes y O se abre. (Por
  ejemplo, firmar módulos DKMS con una MOK local no es compatible con N2.)
- **La política de SBAT (PCR 7).** shim actualiza `SbatLevel` al arrancar,
  con las revocaciones que lleva dentro: el valor nuevo no está en el
  firmware hasta después del reinicio. Habría que leerlo de la sección
  `.sbatlevel` del shim nuevo y comprobar que solo endurece SBAT (uno más
  flojo dejaría arrancar un cargador viejo y vulnerable). Pendiente.

## Autoaprobación de UKI

Con la autoridad, cada UKI necesita una aprobación firmada (SGA1) con su
PCR 11, calculado con `systemd-measure`. Con la autoaprobación, basta con que
la UKI venga firmada (Authenticode, la misma firma de Secure Boot) por la
fundación, cuyo certificado va compilado en el módulo, y con su versión en
una sección `.signet` (`version=N`). Con S cargado, `signet-arranque
aprobar-uki DIR UKI.efi` pasa la UKI entera al módulo, que:

1. calcula su hash Authenticode y comprueba con `verify_pkcs7_signature` que
   la firma es de la fundación y cubre ese hash (`signet_uki.c`; el kernel
   no exporta `verify_pefile_signature`, así que el hash lo hace el módulo);
2. calcula su PCR 11 en `enter-initrd` como `systemd-stub` (comprobado
   arrancando UKI con stubs de verdad: véase abajo);
3. firma con K la aprobación local con umbral base + versión.

La sección `.signet` va firmada pero systemd-stub no la mide, así que no
cambia el PCR 11. Una UKI firmada por otra clave, o con un byte cambiado,
no se aprueba. `n2/pruebas/prueba_uki.c` comprueba en espacio de usuario el
hash (contra `hash-to-efi-sig-list`), el PCR 11 (contra `systemd-measure`) y
la firma.

**Comparado con systemd-stub arrancado.** `systemd-measure` no basta: lo que
cuenta es lo que mide el stub al arrancar, y cambia con la versión.
`n2/pruebas/uki/comparar_stub.py` (en Actions, `uki-stub.yml`) construye UKI
normales y raras con los stubs de systemd 255 (Ubuntu 24.04), 257 (Debian
13), 261 (Ubuntu 26.10) y 263 (Debian sid), las arranca en QEMU + OVMF +
swtpm con un initrd mínimo que lee el PCR 11 y lo compara con el del módulo.
Encontró tres diferencias, ya corregidas:

- una sección vacía no la mide ningún stub (el módulo la medía);
- con una sección medida repetida, systemd 255 mide la última y los stubs
  nuevos la primera: ahora el módulo rechaza la UKI;
- `.ucode` solo la miden los stubs desde la 256: el módulo lee la versión
  del stub de su sección `.sdmagic` (firmada con la UKI).

`.dtbauto`, `.hwids` y `.efifw` (el stub elige entre varias según el equipo)
se rechazan, como `.profile`. Con todo eso, cada UKI que el módulo acepta da
exactamente el PCR 11 real con los cuatro stubs.

## Emparejamiento (SPEC 13)

La llave personal es un papel de uno de tus dispositivos. Para darle a otro
dispositivo B una copia de una compra, la llave L tiene que saber que B es
Signet de verdad; si no, un programa recibiría la clave de la canción en
claro. Cuatro ioctls (`signet-arranque identidad`, `reto`, `atestar` y
`copiar`):

1. **Identidad:** B da el certificado de su EK y su cadena.
2. **Reto:** L comprueba la EK de B y hace `MakeCredential` en software para
   esa EK y el nombre de K_B. El reto lleva un MAC con S: L solo acepta
   respuestas a retos suyos, aunque pasen por el disco y L se reinicie.
3. **Atestación:** B hace `ActivateCredential` (K_B está en el TPM de esa EK)
   y `CertifyCreation` de D_B y de K_B, firmados por K_B, con
   H(nonce, su nivel real, su ID).
4. **Copia:** L comprueba todo, también que D_B y K_B **se crearon con el PCR
   11 en un `enter-initrd` aprobado** (las aprobaciones de la autoridad), y
   copia la licencia para D_B con `RSA_Encrypt` en su TPM. La clave de la
   canción no sale del kernel.

**El hallazgo del camino:** un authValue no se puede atestiguar. Root podría
crear en el TPM de B claves con los mismos atributos y una contraseña suya, y
pasar ActivateCredential y Certify. Lo que se puede atestiguar es cómo se creó
una clave: el módulo crea D y K al aprovisionar con el PCR de fase en sus
datos de creación (`creationPCR`), y una clave creada después por root lleva
otro PCR 11. `n2/pruebas/prueba_emparejar.sh` prueba ese ataque y otros tres;
la demo de la VM (pasos 18 y 19) empareja dos VM, cada una con su TPM: B no
puede abrir la compra antes, un reto falsificado no vale, y después B
reproduce con su copia y lo que suena lleva su marca.

**Tabla, copias y recibos (SPEC 13.4):** el estado de propiedad vive en un
índice NV (`0x0181A111`) que solo se lee y se escribe con S y lleva un HMAC
con S: root no puede leerlo para restaurarlo luego, ni falsificarlo. Ahí
están la tabla de emparejados (hasta 8, con el nombre de su K), las copias
dadas (compra, serie, dispositivo) y las liberadas en este dispositivo. Cada
copia lleva su número de serie en la etiqueta OAEP. `signet-arranque liberar`
(B devuelve una copia: ya no la abre, ni restaurando el archivo, y firma un
recibo con K) y `desemparejar` (la llave, con los recibos; sin ellos, como
mucho 4 veces). Probado en la VM (pasos 20 y 21) y en
`prueba_emparejar.sh`.

**Préstamo y reventa (SPEC 13.5):** `signet-arranque transferir` (ioctl
`TRANSFERIR`) comprueba la llave de otro dueño como al emparejar y le vende
(la del vendedor deja de abrirse; el comprador recibe una licencia original
y puede volver a vender) o le presta (el original del prestamista se bloquea
hasta que vuelva; el préstamo lleva su duración en la etiqueta OAEP, en ms
de uso del TPM del que lo recibe). Solo si no hay copias de esa compra
fuera. `recoger` (ioctl `RECOGER`) recibe copias o un préstamo devuelto con
sus recibos. El reloj del TPM puede volver atrás tras un corte: el préstamo
usa el mayor visto, y cada arranque con `safe = NO` gasta una hora (con
swtpm no se ha podido provocar ese caso). La demo hace la reventa (pasos 22
y 23, con una tercera VM, la llave de Luis); `prueba_emparejar.sh`, también
el préstamo, la devolución y la caducidad.

**PIN del dueño (SPEC 13.1):** el estado guarda HMAC(S, PIN); sin S no se
puede probar ningún PIN, ni fuera ni contra el TPM, y el módulo cuenta los
fallos en el mismo estado (desde el tercero, esperas de 1, 2, 4… minutos de
reloj del TPM). No usa la protección contra diccionario del TPM: es común a
todo el TPM (bloquearía, por ejemplo, el PIN de un disco cifrado) y root
suele poder reiniciarla con la autorización de lockout vacía.
`signet-arranque pin` lo pone; con `SIGNET_PIN`, el ayudante desbloquea el
descriptor (ioctl `DESBLOQUEAR`, 60 s) antes de copiar, transferir o
desemparejar sin recibo. Probado en la VM (sin PIN no copia) y en
`prueba_emparejar.sh` (sin PIN, equivocado, bloqueo y espera).

**Recuperación y robo, con la tienda (SPEC 13.6; decidido así):** el dueño
tiene una identidad T (Ed25519 de una semilla que se apunta como frase de
recuperación, `signet dueno`). La tienda apunta cada venta con su dueño y la
K de la llave compradora (`vender --dueno --k`). Al vender entre llaves, el
módulo firma con K un registro de la transferencia (SGT1) que el comprador
lleva a la tienda (`registrar-transferencia`): así quien vendió no puede
recuperar luego lo vendido. `recuperar` (con la frase) vende otra vez a la
llave nueva lo que sigue siendo del dueño y publica la revocación de la vieja,
firmada; `revocar-llave` lo mismo para una robada (que sin PIN ya no puede
emparejar ni transferir). Probado en `prueba_emparejar.sh` (pasos 18 y 19).

Falta: que las llaves apliquen las revocaciones de la tienda (necesitan una
clave de la tienda en la que confíe el módulo).

## FLAC

El audio va en FLAC sin pérdidas: la canción de prueba ocupa el 19 % del PCM
(0,39 MB frente a 2,1 MB). Cada trama del `.signet` es una trama FLAC entera
(4410 muestras por canal):

```
nonce (12) | h (1) | cabecera FLAC (h bytes, en claro) | resto cifrado | etiqueta (16)
AAD = índice de la trama (u32) || cabecera FLAC
```

La cabecera en claro (tamaño de bloque, frecuencia, canales, número de
trama) deja ver la estructura sin dar el audio, como las «subsamples» de CENC;
va autenticada, así que cambiarla hace fallar la trama. El códec va en las
reglas SGR1 (bit 2 de los indicadores): hacer pasar un FLAC por PCM cambia la
etiqueta OAEP y la licencia no se abre.

**Por qué un decodificador propio.** Descomprimir fuera del kernel (N2) o del
TEE (N1) sería sacar el audio en claro. `n2/modulo/signet_flac.c` es un
decodificador FLAC de 16 bits de unas 300 líneas: solo aritmética entera, sin
memoria dinámica (el espacio de trabajo, canales × muestras enteros de 32
bits, lo da quien llama), y sin depender del kernel, así que el mismo archivo
se compila en `signet.ko`, en la TA de OP-TEE y en espacio de usuario para
probarlo. Admite todo FLAC de 16 bits: subtramas constantes, literales, de
predictor fijo y LPC; residuo Rice y Rice2 con escapes; bits desperdiciados;
los tres modos estéreo; y comprueba los CRC-8 y CRC-16. Una trama maliciosa
no puede desbordar nada: los acumuladores se calculan en 64 bits y lo que se
sale de 16 bits se rechaza.

**Pruebas** (`n2/pruebas/prueba_flac.py`, en Actions): 792 codificaciones con
libFLAC (los 9 niveles, mono, estéreo y 4 canales, cuatro frecuencias, varios
tamaños de bloque y señales que fuerzan cada tipo de subtrama) salen idénticas
muestra a muestra; unas 3500 tramas dañadas, cortadas o de basura se rechazan sin
errores de memoria (ASan y UBSan); y 1,4 millones de entradas de libFuzzer no
lo han roto. En las demos, lo que sale por los altavoces de la VM N2 y por el
DAC seguro de N1 se compara con el original (`detectar --original`): la
diferencia es la marca de agua (SNR de unos 23 dB con la marca v2). El
reproductor N3 decodifica con libFLAC.

## Marca de agua v2

La marca v1 era espectro ensanchado muestra a muestra (±1 por muestra,
43 dB por debajo de la música). Con música real (siete grabaciones con
licencia libre, `marca/descargar_musica.py`, y `marca/banco.py`) aguantaba
la grabación analógica, MP3 y AAC a 128 kbit/s, el remuestreo y el ruido, pero
**no** un cambio de velocidad del 1 % ni de tempo del 3 % (0 de 7), ni que se
quitara el principio de la canción (0 de 7: buscaba la marca desde la
primera muestra), ni Opus a 32 kbit/s (1 de 7). Una secuencia por muestra se
desincroniza en cuanto el tiempo se estira.

La v2 (SPEC §8) es un patchwork en casillas tiempo-frecuencia: en cada trama
de la STFT (2048 muestras, salto 1024), 32 casillas de 8 bins entre ~0,5 y
~6 kHz suben o bajan 1 dB según chips SHA-256 del ID y del número de trama. La
detección mide la energía de las casillas, le quita la música y la
correlaciona con los chips, buscando el desfase en toda la canción y la
escala de tiempo (±4 %, velocidad y tempo). Resultados (umbral z = 10):

| Ataque (7 canciones, 30 s) | v1 | v2 (z mínimo) |
|---|---|---|
| ninguno, grabación analógica, MP3 128k, AAC, Vorbis, ecualizador, compresor, mono | 7/7 | 7/7 (23,9) |
| MP3 64k | 6/7 | 7/7 (20,4) |
| Opus 32k | 1/7 | 7/7 (17,1) |
| velocidad +1 %, tempo +3 % | 0/7 | 7/7 (23,5) |
| sin los 10 primeros segundos | 0/7 | 7/7 (21,0) |
| ruido a 20 dB | 7/7 | 7/7 (16,4) |
| colusión de 2 / 3 copias | 7/7 / 7/7 | 7/7 (13,9) / 5/7 (8,6) |

El umbral sale de calibrar con 144 IDs ajenos sobre música real: el máximo
por ID sigue una distribución de Gumbel (media 5,8, desviación 0,24, máximo
6,6); con un millón de candidatos se esperaría como mucho ~8,3. La colusión
de la v1 aguantaba mejor, pero con su umbral de 6 un millón de candidatos
daría falsos positivos.

En el kernel y la TA, `signet_marca.c` hace lo mismo con enteros: FFT de 2048
puntos en coma fija (dos canales por FFT, uno como parte real y otro como
imaginaria, porque las ganancias son reales y simétricas), la tabla de senos
generada por `generar_seno.py`, y un retardo de 2048 muestras (46 ms) que se
vacía al acabar la canción. Coincide con la referencia en Python a ±1 LSB
(`n2/pruebas/prueba_marca.py`, en Actions). Cuesta dos FFT por cada 1024
muestras y par de canales; la memoria es de 12 KB por canal más 16 KB.

La canción sintética de la demo tenía solo tonos puros, y en las casillas
casi no había energía que modular: se le han añadido armónicos, percusión y
reverberación, como en una grabación de verdad.

Pendiente: escucharla (está a unos 27 dB por debajo de la música, como un
cambio de nivel de bandas estrechas; las muestras para comparar se generan en
`marca/escuchar/`), un modelo psicoacústico que ajuste la fuerza, y la
colusión de tres o más dispositivos.

## Revocaciones que aplican las llaves (SPEC 13.6)

La tienda revoca la llave de quien la pierde (al recuperar con la frase) o
denuncia un robo. Antes solo lo publicaba; ahora los módulos lo aplican:

- **Lista firmada con versión** (`SGD1`): los IDs revocados, en orden, y la
  firma RSA-2048 de la tienda. La parte pública de esa clave va compilada en
  el módulo (`signet_tienda.h`, de `n2/vm/claves/tienda.pem` en las pruebas),
  y la firma la comprueba el TPM, como las de la autoridad.
- **Sin vuelta atrás**: la versión más alta vista se guarda en el estado de
  propiedad (en NV, con el HMAC de S; magia `SGE3`). Una lista más vieja se
  rechaza, y si ya se vio alguna, no hay operaciones de propiedad sin ella.
- **Viaja con las compras**: cada venta lleva la lista vigente y sus reglas
  exigen esa versión (bytes 20 a 23 de SGR1, que forman parte de la etiqueta
  de la licencia). Quien compra algo nuevo tiene que dársela a su módulo; el
  reproductor guarda la más nueva junto al dispositivo, para abrir también
  las compras viejas.
- **Qué se niega**: con la lista cargada, una llave no empareja, no copia y no
  vende ni presta a un dispositivo revocado; y un dispositivo que se ve en la
  lista no atestigua (no recibe nada) ni copia ni transfiere.

Probado en el núcleo con swtpm (`prueba_emparejar.sh`, paso 20: lista
falsificada, vuelta atrás, sin lista, llave robada que deja de operar, y una
copia a un dispositivo no revocado que sí se hace) y en la VM (demo N2, paso
24, con el módulo de verdad).

**Atestación en los dos sentidos.** Un ladrón que nunca carga una lista
nueva podía seguir vendiendo lo que tenía. Ahora quien recibe comprueba antes
a quien envía: quien envía resuelve un reto de quien recibe (su atestación
lleva 16 ceros como destinatario); el módulo de quien recibe la comprueba con
el ioctl `COMPROBAR` (que es Signet y que ninguno de los dos está revocado) y
solo entonces atestigua, con el ID de quien envía como destinatario, en el
mismo descriptor, una sola vez y antes de un minuto. Quien envía calcula los
datos con su propio ID: una atestación hecha para otra llave, o sin
destinatario, no le vale. En el ayudante, `signet-arranque atestar` (quien
envía) y `atestar-para` (quien recibe). La demo N2 hace los mismos arranques
que antes: cada dispositivo aprovecha el arranque en que da su identidad o
pone su reto para resolver el del otro. Queda un caso: quien recibe sin
haber visto nunca una lista tan nueva como la revocación (el que compra algo
nuevo en la tienda la recibe).

## Convivir con PipeWire

En un escritorio, PipeWire tiene abiertas las salidas de ALSA, y `signet.ko`,
que escribe en ALSA desde el kernel, recibía «ocupado» (`EBUSY`). El
reproductor (`n2-reproducir`) usa ahora el protocolo estándar de reserva de
dispositivos de audio por D-Bus (`org.freedesktop.ReserveDevice1.AudioN`, el
de JACK), que WirePlumber y PulseAudio respetan (`signet/reserva.py`): pide la
tarjeta con prioridad alta, el servidor la suelta y la cierra, el módulo la
abre, y al terminar (después de cerrar el módulo) se devuelve.

Probado contra el WirePlumber 0.5 de verdad de este portátil: sin reserva,
`hw:2,0` da «ocupado»; con ella, WirePlumber la suelta en 0,14 s, se abre
directamente y, al devolverla, la recupera y vuelve la salida de los
altavoces. La primera versión no atendía D-Bus mientras tenía la tarjeta:
WirePlumber, al ver que alguien la tenía, le pidió que se la devolviera, no
recibió respuesta, dio el intento por fallido y no la volvió a coger (el
escritorio se quedó sin sonido hasta reiniciar WirePlumber). Ahora la reserva
atiende D-Bus en un hilo propio y contesta que no mientras suena. Una prueba
con un bus privado y un servidor simulado que se comporta igual
(`n2/pruebas/prueba_reserva.py`, en Actions) detecta ese fallo.

## Bluetooth en N2

En Linux, el audio A2DP lo codifica en SBC PipeWire, en espacio de usuario, y
lo escribe en el canal L2CAP que le da BlueZ. En N2 el audio en claro no puede
salir del kernel, así que lo hace el módulo:

- **Codificador SBC propio** (`n2/modulo/signet_sbc.c`), con enteros: 8
  subbandas, 16 bloques, asignación por sonoridad, estéreo conjunto o mono,
  16 a 48 kHz. El prototipo del filtro de análisis es el de la especificación
  A2DP (`generar_sbc.py`). `n2/pruebas/prueba_sbc.py` (en Actions) lo compara
  con el de libsbc de BlueZ con la misma configuración: con la canción de
  demo y con piano, rock y pop reales, a 44,1 y 48 kHz, en mono y estéreo y
  con bitpool de 2 a 128, la SNR es la misma o un poco mejor (29 dB con la
  demo a bitpool 53; 35 a 61 dB con música real), y el decodificador de
  libsbc acepta todas las tramas (CRC incluido).
- **Paquetes A2DP**: cabecera RTP, número de tramas y tramas SBC, sin pasar
  del MTU del canal; probados con tres MTU (secuencia y marca de tiempo
  seguidas, y las mismas tramas que sin empaquetar).
- **En el módulo**: `ABRIR` acepta, en lugar de la tarjeta, un canal L2CAP
  conectado (`bt_fd`). Solo si las reglas permiten Bluetooth (bit 1 de SGR1,
  que hasta ahora no se aplicaba), y nunca por un controlador virtual
  (`hci_vhci`): con uno, root se haría un auricular falso en software y se
  quedaría con el SBC, como con la tarjeta Loopback (decidido así). Envía los
  paquetes a ritmo, como mucho 150 ms por delante del audio.
- **En la demo N2** (paso 4): un lanzamiento sin Bluetooth no suena por
  Bluetooth (el módulo lo rechaza antes de mirar el canal). Para el auricular
  falso se intentó usar `btvirt` de BlueZ (dos controladores virtuales), pero
  no puede crearlos: los configura por debugfs, que lockdown=confidentiality
  bloquea. Así que N2 ya se lo impide a root; aun así, root podría escribir
  su propio emulador sin debugfs, y el módulo rechaza cualquier controlador
  virtual, pero ese rechazo no se ha podido ejercitar en la VM.

Lo que falta: en la VM no hay Bluetooth de verdad (ni virtual, con
lockdown), así que el envío solo se ha probado fuera del kernel; y el reproductor se conecta él mismo por L2CAP
(`n2-reproducir --l2cap`), cuando un auricular de verdad habla con BlueZ:
falta registrar un punto final A2DP en BlueZ (`MediaEndpoint1`) y pedir el
canal con `MediaTransport1.Acquire`. Cualquier cosa que haga de auricular
recibe SBC, una copia digital con pérdidas y con la marca: por eso lo decide
la discográfica.

## Marca de agua v3: con clave secreta

Una revisión (de otra sesión de Claude) señaló el fallo más grave del diseño:
los chips de la marca salían del ID del dispositivo, que es público.
Cualquiera podía calcular la marca de otro dispositivo y estamparla en
cualquier audio: la marca servía para detectar, pero no para atribuir, y
hasta para incriminar a un inocente.

Ahora cada dispositivo tiene una **clave de marca** secreta, W (SPEC 6.4):

- La tienda la saca de su secreto de marca y del ID:
  `W = HMAC-SHA256(secreto, "signet-marca" || ID)`. Así puede calcular la de
  cualquier dispositivo al buscar una filtración, sin guardar nada más.
- Se la da al dispositivo cifrada para su clave D (RSA-OAEP, etiqueta
  `signet-marca`), con cada compra (`licencia.marca`) o con un alta
  (`signet alta-marca`) para los dispositivos que reciben compras de una llave
  y no de la tienda. Solo la abre el TPM con S, dentro del kernel, o la TA.
- Los chips salen de W: `H("signet-marca3" || W || k)`.
- `ABRIR` (en el módulo y en la TA) exige W y se niega a reproducir sin ella:
  no se puede quitar la marca ni cambiarla por otra (demo N2, paso 4).

Lo que queda: en N3, W la ve el dueño del dispositivo (N3 no tiene entorno
seguro); y la tienda puede calcular cualquier marca, así que una marca señala
un dispositivo, pero por sí sola no prueba que su dueño filtrara la grabación.

## Ataques a la marca que conocen el esquema

La misma revisión pedía probar ataques pensados para esta marca, no solo los
habituales. `marca/banco.py --dedicados` los mide con las siete grabaciones,
y también el coste para quien ataca (SNR del audio atacado frente al original
sin marca; la marca sola está a 26 dB). Los cálculos pesados se hacen en
Actions (`calibrar-marca.yml`, a mano), no en el equipo local.

Con la detección de antes, dos cosas la quitaban: la velocidad a trozos
(±5 % cada 1,5 s: 0 de 7) y, en parte, el cambio de tono sin cambiar el tempo
(z bajaba a 10–14). Se ha cambiado la detección:

- la búsqueda global prueba también el **tono** (frecuencias escaladas, el
  tiempo no);
- una búsqueda **por ventanas** de unos 3 s, cada una con su desfase y su
  escala (hasta ±6 %), unidas por programación dinámica: la cadena tiene que
  avanzar por la canción a un ritmo coherente. Su puntuación se calibra con
  claves ajenas sobre música real (media 3,86 y desviación 0,34 por ventana
  con grabaciones de 30 s) y se pasa a la escala de la global, con el mismo
  umbral. Con grabaciones de 90 s, las claves ajenas no pasan de 5,96: la
  calibración es conservadora con grabaciones más largas.

Resultados (umbral z = 10, 7 canciones de 30 s):

| Ataque | detecta | z mínimo | coste |
|---|---|---|---|
| ganancias aleatorias de ±1/±2/±3 dB en las casillas de la marca | 7/7 | 25,7 | 24,8 / 22,3 / 19,8 dB |
| velocidad a trozos ±5 % cada 1,5 s | 7/7 (antes 0/7) | 10,2 | — |
| «wow» ±2 % (periodo 4 s) | 7/7 | 12,5 | — |
| tono +2 % / −3 % sin cambiar el tempo | 7/7 | 23,2 | — |
| colusión: media de 2 copias | 7/7 | 14,7 | 29 dB |
| colusión: media de 3 copias | 6/7 | 9,8 | 30,7 dB |
| colusión: mediana de 3 copias | 5/7 | 9,7 | 29,2 dB |
| colusión: mínimo por casilla de 3 copias | 7/7 | 13,2 | 26,5 dB |
| colusión: media de 5 copias | 0/7 | 6,1 | 32,9 dB |

Los ataques habituales siguen igual (`marca/banco.py --colusion`: todos 7/7,
z mínimo 16,2). Las claves ajenas no pasan de 7,0.

La **colusión es el punto débil**: varios dispositivos juntos quitan la
marca. Con una canción entera aguanta más (z crece más o menos con la raíz
de la duración: 31,7 a 30 s y 56 a 90 s en una grabación), pero no lo
resuelve. Haría falta un código resistente a la colusión (por ejemplo, de
Tardos), que queda pendiente.

## Escuchas a ciegas y fuerza de la marca

Nadie había escuchado la marca. `marca/escuchar.py` genera, para cada una
de las siete canciones, 20 s con y sin marca, y una prueba a ciegas: dos
archivos, A y B, y solo uno lleva la marca (al azar; las soluciones, aparte).
Adivinando, se acierta la mitad; 6 o 7 de 7 pasa solo 1 de cada 16 veces.

El usuario la hizo con un altavoz Bluetooth (sin auriculares):

| Fuerza | Aciertos | |
|---|---|---|
| ±1 dB (la de entonces) | 6 de 7 | se oía: «más flojo y menos puro», una pérdida de definición |
| ±0,5 dB | 4 de 7 | azar |
| ±0,75 dB | 3 de 7 | azar |

Con los bancos de ataques en Actions para cada fuerza (`calibrar-marca.yml`
con `alfa`), ±0,5 dB aguanta lo habitual pero no la velocidad a trozos ni
la colusión de dos copias; ±0,75 dB aguanta todos los ataques habituales
(17 de 17, z ≥ 12,7), el ruido en las casillas y el cambio de tono, y
peor la velocidad a trozos (4 de 7), el «wow» (6 de 7) y la colusión de
tres copias (2 de 7). **La marca pasa a ±0,75 dB** (`ALFA` en
`signet/marca.py` y `generar_seno.py`, de donde sale `signet_seno.h` para el
kernel y la TA). Falta una prueba con buenos auriculares y más oyentes.

## La MOK del dueño, antes de aprovisionar

Una MOK inscrita después de aprovisionar ya no servía (el PCR 14 cambia y S
no sale). Pero si el dueño ya tenía una MOK suya al instalar Signet (en Fedora
es lo normal para firmar NVIDIA o VirtualBox), el PCR 14 quedaba fijado con
ella, y con su clave root podía firmar un módulo que leyera S de la memoria
del kernel.

Ahora el módulo comprueba la lista MOK al aprovisionar. shim mide en el
PCR 14 un evento «MokList» con el SHA-256 de lo mismo que copia en
`MokListRT`: primero sus certificados de proveedor y luego las MOK del
usuario (comprobado leyendo `mok.c` de shim). El módulo repite el PCR 14 con
el registro del firmware, comprueba que coincide con el real, que el
SHA-256 de `MokListRT` es lo medido, y que solo hay certificados de la
fundación o de proveedores de shim conocidos (`signet_shim.h`, que saca
`generar_shim.py` de la sección `.vendor_cert` de cada shim: ahora Canonical
y Debian; con el shim de otra distribución no aprovisiona hasta añadirlo).
Demo N2, paso 10b: con la MOK del atacante ya inscrita y un TPM nuevo, no
aprovisiona; los dispositivos normales sí.

## Fuzzing

En N2 hay que confiar en el kernel entero: un fallo de memoria en el código
del módulo que analiza entrada no fiable dejaría leer S. Ese código se prueba
ahora con libFuzzer, ASan y UBSan (`n2/pruebas/fuzz/`, un minuto por arnés en
cada push):

- `fuzz_flac`: tramas FLAC (quien tiene el archivo).
- `fuzz_uki`: la UKI que root da para autoaprobarla.
- `fuzz_registros`: lo que llega por ioctl (listas de revocaciones,
  aprobaciones, revocaciones de la autoridad, aprobaciones locales, la cadena
  de certificados de otro dispositivo) y la repetición del PCR 7 con un
  registro de eventos.
- `fuzz_tpm`: respuestas del TPM, con un TPM falso que contesta lo que da el
  fuzzer (alguien interpuesto en el bus), en las órdenes de cada arranque y
  de lectura del estado.

Las primeras ejecuciones encontraron **dos lecturas fuera de límites en el
analizador de UKI**, las dos al alcance de root con una UKI preparada:

1. Si el campo de longitud del bloque de firma (`dwLength`) valía menos de 8,
   la longitud de la firma daba la vuelta (unos 4 GB) y el verificador PKCS#7
   habría leído memoria del kernel fuera de la UKI.
2. La entrada de la tabla de certificados se leía antes de comprobar que las
   cabeceras estaban dentro del archivo.

Corregidos los dos, los cuatro arneses pasan 5 minutos (de 3 a 68 millones de
entradas) sin fallos.

## Comparación con Ubuntu (secboot) y Windows (BitLocker)

| | Signet N2 | Ubuntu, cifrado con TPM (secboot) | Windows (BitLocker) |
|---|---|---|---|
| Qué se arranca | UKI firmada | `kernel.efi` firmado por Canonical (kernel + initramfs genérico) | Gestor de arranque y kernel de Microsoft |
| PCR | 11 (firmado), 7 y 14 (fijos) | 4, 7 y uno de configuración del kernel (línea de órdenes, modelo, fase; probablemente el 12). Opcionales: 0 y 2 | 7 y 11 (y 4 desde 2024, contra la vuelta atrás) |
| Actualizaciones | `PolicyAuthorize` con la firma de la autoridad | `PolicyAuthorize` con una clave del propio dispositivo; snapd vuelve a sellar | PCR 7 registra la autoridad firmante, no el hash |
| Cierre de fase | PCR 11 += `leave-initrd` | Fase del initramfs en su PCR de configuración | PCR 11 sellado a 0; el gestor de arranque lo cambia al pasar el control |
| Revocación | Contador NV (`PolicyNV`) con aprobaciones locales firmadas por K | Contador en NV (`PolicyNV`) | PCR 4 desde 2024 |

En Windows, el equivalente del audio N2 es el *Protected Media Path* con
drivers de audio de confianza. PlayReady SL3000 es el equivalente de N1
(TEE), aunque la documentación encontrada trata del vídeo.

## VM de pruebas (sin descargas)

`mtools` no está instalado, pero no hace falta: la partición EFI puede ser un
directorio del anfitrión servido como FAT por QEMU (`-drive
file=fat:rw:DIR`). Registrar la MOK pasa por MokManager en la consola de la
VM, que se puede manejar por el puerto serie.

Todo está ya en la máquina de desarrollo:

- QEMU con KVM y OVMF con Secure Boot (`OVMF_CODE_4M.secboot.fd` y
  `OVMF_VARS_4M.ms.fd`).
- swtpm como TPM de la VM.
- shim firmado de `/usr/lib/shim`. La UKI se monta con `ukify` (paquetes
  `systemd-boot-efi` y `systemd-ukify`). El GRUB firmado de
  `/usr/lib/grub/x86_64-efi-signed` solo se usa en el arranque de instalación.
- El mismo kernel 7.3.0-11 que el anfitrión, con sus módulos.
- Un initramfs con busybox y la raíz del anfitrión compartida en solo lectura
  por 9p, para tener Python, numpy, cryptography y tpm2-tools.
- Audio con `-device intel-hda -device hda-duplex` y `-audiodev wav` para
  grabar lo que llega a los «altavoces» y pasarle el detector de marca.
- Una clave propia de «fundación» para firmar `signet.ko`, registrada como
  MOK en la VM. No se usa la MOK del anfitrión.

Ataques previstos:

- desactivar Secure Boot;
- registrar otra MOK y cargar un módulo modificado;
- `snd-aloop` como salida;
- `tpm2_rsadecrypt` desde el espacio de usuario;
- lockdown en `integrity` con lectura por BPF.
