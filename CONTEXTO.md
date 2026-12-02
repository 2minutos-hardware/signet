# Contexto del proyecto Signet

Este documento recoge las ideas y decisiones de diseño tomadas hasta ahora,
para que cualquier persona o sesión de Claude pueda continuar sin perder el
hilo. Si eres una sesión de Claude: lee esto y `LEEME.md` antes de nada.

- **Nombre:** Signet, con archivos `.signet` (antes «sello», un nombre
  provisional). `.sig` se descartó porque es la extensión de las firmas de
  GnuPG y de `signify`.
- **Repositorio:** público, en `github.com/2minutos-hardware/signet`. La web
  (`docs/index.html`, un solo archivo sin recursos externos) está en GitHub
  Pages (`2minutos-hardware.github.io/signet`, enlazada en la ficha del
  repositorio), y el dueño la copia a mano a `dosminutos.es/signet`: si se
  cambia, hay que pasarle el archivo otra vez.
  - Código GPL-2.0; especificación, documentación y web CC BY 4.0.
  - `README.md` y la web (`docs/`, GitHub Pages) están en inglés; las notas
    de diseño, en español.
  - Se hizo público el 29-11-2026, con la web en GitHub Pages. Ese mismo día
    se puso privado y se desactivó Pages, a petición del dueño, y el 30-11-2026
    se volvió a hacer público y se reactivó Pages. La web irá también en
    `dosminutos.es/signet`.

## La idea

Un **formato abierto de música en propiedad**: la compras una vez, es tuya,
suena en todos *tus* dispositivos sin internet, el archivo no se puede
compartir y cada copia que se filtre deja rastro.

Origen: el problema de la "música imposible de descargar", inspirado en cómo
protege el Blu-ray (AACS: claves por reproductor homologado y revocación).
Ejemplo motivador: las descargas de Spotify no se pueden pasar al reproductor
del coche.

## Principios asumidos

- **Evitar toda copia es imposible**: lo que suena por un altavoz siempre se
  puede grabar (agujero analógico). Ningún formato lo ha conseguido (CD,
  Blu-ray, Spotify). El objetivo es **crear un formato nuevo con valor propio**,
  con una protección razonable:
  1. impedir la copia fácil (compartir el archivo, capturarlo del sistema);
  2. que toda fuga deje rastro (marca de agua del dispositivo);
  3. no castigar al usuario legal.
- Se protege **por software el flujo digital** dentro del equipo; la salida
  analógica se acepta como grabable.
- Como la grabación analógica ya es posible y casi perfecta, **bloquear
  Bluetooth o DACs USB apenas añade seguridad** y molesta mucho al usuario:
  se decidió permitirlos y confiar en la marca de agua.
- **Seguridad en las claves, no en el secreto del método** (Kerckhoffs):
  nada de algoritmos caseros; AES estándar y claves distintas por dispositivo.
- **Formato abierto (open source)**, para que se pueda auditar y convertirse
  en estándar. Precedentes: FIDO2/passkeys (el modelo más parecido), TPM 2.0,
  OP-TEE, AV1, FLAC/Opus, CENC.

## Concepto central: el "dialecto" por dispositivo

Un **único módulo abierto que descodifica de forma distinta en cada
dispositivo**, según un secreto que solo tiene su TPM (o su TEE).

- Cada dispositivo tiene una clave que nunca sale del chip y publica su clave
  pública.
- La tienda prepara cada canción en el dialecto del comprador usando esa
  clave pública (*key wrapping*): el audio se cifra **una sola vez** en origen
  y lo que se sella para cada comprador es solo la clave de la canción.
- El chip solo libera la clave si el sistema está intacto (sellado a PCR).
- Idea de mejora: **cifrado selectivo** dentro del códec (cifrar partes
  críticas de cada trama), para que nunca exista un flujo comprimido limpio.

## El archivo: solo datos, nunca ejecutable

Se descartó que la música fuera un ejecutable (riesgo de malware, analizable,
dependiente de la plataforma). Toda la lógica está en el módulo. El archivo
lleva: cabecera, metadatos, **reglas declarativas** (transferible, Bluetooth,
nivel mínimo), licencia (clave sellada), audio cifrado y firma del
artista/discográfica. Base prevista: contenedor ISOBMFF o Matroska, códec FLAC u
Opus, cifrado compatible con CENC. Si algún día hiciera falta poder renovar
las defensas, una máquina virtual cerrada estilo BD+ en una v2.

## Niveles de seguridad (como Widevine L1/L3)

| Nivel | Dónde se descifra | Uso |
|---|---|---|
| **N1** | En hardware: TEE (ARM TrustZone + OP-TEE) con salida de audio protegida, o DAC/auriculares/amplificador seguro que descifra por dentro | Objetivo principal: coches, reproductores dedicados |
| **N2** | Módulo de kernel + TPM + Secure Boot + kernel lockdown + sellado a PCR (con `PolicyAuthorize`) + lista blanca de salidas de audio | **Mínimo del estándar** en PCs con Linux/Windows |
| **N3** | Servicio en espacio de usuario + TPM | **Solo para prototipo**: se puede modificar o interceptar (`LD_PRELOAD`, depurador, `snd-aloop`) |

Conclusiones sobre los niveles:
- N3 sirve para la prueba, **no en la práctica**.
- N2: Secure Boot impide cargar un módulo modificado, pero el dueño puede
  añadir claves MOK o desactivarlo; por eso hay que **combinarlo con sellado al
  PCR 7**. Quedan las vulnerabilidades del kernel en ejecución (se mitigan con
  revocación vía dbx/SBAT y versiones mínimas), los drivers legítimos de
  captura (`snd-aloop`, que va firmado: lista blanca de hardware real) y los
  ataques físicos (bus del TPM: usar fTPM/Pluton o sesiones cifradas; DMA:
  IOMMU).
- **DAC USB falso**: un aparato (por ejemplo, una Raspberry Pi Zero en modo
  gadget) que se presenta como tarjeta de sonido y graba una copia digital
  perfecta. Ningún software lo evita; solo el N1. Se aceptó como riesgo
  porque la grabación analógica ya es casi igual de buena.
- N1 **no necesita** SB/PCR/lockdown del sistema operativo: no confía en él.
  Necesita el equivalente dentro del chip (arranque seguro del firmware del
  DAC o de la cadena TrustZone, almacenamiento seguro ligado a la clave única
  del chip). Tampoco requiere mantener un módulo por versión de kernel: con
  DAC seguro basta una librería en espacio de usuario (libusb) que transporta
  datos cifrados; con TEE se usa el driver TEE que ya trae Linux (`/dev/tee0`).
- **Coches**: el multimedia usa Android Automotive, Linux propio/AGL o QNX
  (este último no es Linux), a menudo con hipervisor. Un módulo de kernel es
  inviable allí; el camino es N1 en el TEE o en el amplificador.
- **PCs**: casi todos tienen TPM 2.0 (Windows 11 lo exige). Mac/iOS quedan
  fuera salvo que Apple colabore. En x86 de consumo no hay TEE utilizable
  (SGX retirado), así que en PC el N1 sería un DAC seguro por USB.
- **TPM de la máquina de desarrollo: Microsoft Pluton** («Pluton.TPM.A»,
  revisión 1.38, en el Ryzen 5 8645HS), no el fTPM de AMD. Va dentro del
  chip (no hay bus externo que espiar) y tiene `PolicyAuthorize`,
  `VerifySignature` y `LoadExternal`.
  - Su firmware es de Microsoft y cerrado. Es un punto delicado de confianza
    y de comunicación para un formato abierto.
  - No ejecuta código de terceros, así que no sirve como TEE para N1 (igual
    que el PSP de AMD, cuyo `amdtee` solo carga TA firmadas por AMD).
  - **Riesgo:** borrar el TPM o cambiar en la BIOS entre Pluton y el fTPM
    cambia la semilla del TPM. Las claves de dispositivo de N2 y N3 dejan de
    cargar y se pierden las compras. Hace falta la recuperación (llave
    personal o respaldo).
- **Decisión: no exigir hardware extra al usuario.** Nadie va a comprar un
  chip o un DAC solo para escuchar música. N1 se apoya en el TEE que ya traen
  los móviles, los coches y las placas ARM (TrustZone). En PC, N2 es el
  máximo sin hardware extra.
- **Obstáculo de adopción de N1**: en los móviles comerciales el TEE es
  cerrado (Qualcomm QSEE, Trustonic Kinibi…). No se puede instalar una TA
  propia sin la firma del fabricante, como ocurre con Widevine L1. Hace falta
  un acuerdo con los fabricantes o empezar por coches y placas con OP-TEE.
- **Altavoces**: los analógicos funcionan todos detrás de un DAC seguro. Los
  digitales (Bluetooth, Wi-Fi, USB, HDMI) solo si llevan el chip N1 dentro.
  Un DAC seguro no debe tener salidas digitales en claro.

## Llave personal y uso real

Si solo sonara en **un** dispositivo, nadie lo compraría (lección de iTunes
con DRM y de Microsoft PlaysForSure/Zune). Decisión:

- La música se sella a una **llave personal** protegida con **PIN o huella** y
  bloqueo tras varios intentos. **Decidido (02-12-2026):** la llave es un papel
  que hace uno de tus dispositivos Signet (PC con TPM, móvil o coche con TEE),
  sin hardware extra; un chip aparte (tarjeta NFC JavaCard) queda como opción.
  Diseño completo en `SPEC.md`, sección 13.
- Los dispositivos (coche, PC, auriculares) se **emparejan** con la llave
  (hasta N), sin internet, y guardan su propia copia sellada.
- **Transferencia, préstamo y reventa** de llave a llave, **solo en local**
  (decidido el 02-12-2026; sin registro online), con **contador
  antirrepetición** en el entorno seguro. PIN y tiempo de espera para
  transferencias masivas.
- **Emparejar exige atestación:** antes de copiar una compra, la llave
  comprueba que el otro dispositivo es Signet de verdad (EK con certificado,
  ActivateCredential y CertifyCreation: sus claves se crearon en un arranque
  aprobado). Prototipo en el núcleo TPM (`n2/pruebas/prueba_emparejar.sh`);
  falta llevarlo al módulo.
- **Recuperación**: **decidido (02-12-2026): con la tienda.** El dueño prueba
  su identidad con la frase de recuperación impresa; la tienda le vuelve a
  vender lo que sigue siendo suyo (sabe de las ventas entre llaves por los
  registros firmados que lleva el comprador) y publica la revocación de la
  llave perdida. Se descartó la llave de respaldo sin internet: si la llave
  «perdida» aparecía, la compra quedaba duplicada.
- **Robo**: sin PIN no sirve de nada; los dispositivos ya emparejados siguen
  funcionando; la llave nueva emite un certificado de anulación fechado (que
  también exculpa ante una fuga posterior).

## Sin internet

Reproducir no necesita internet nunca. Emparejar y transferir: local (NFC,
USB, Bluetooth). Comprar: en soporte físico, o online y después offline. Las
actualizaciones de configuraciones válidas (`PolicyAuthorize`) y las listas
de revocación viajan con cada compra o actualización, como en el Blu-ray.
Internet es opcional (compra cómoda, anulación inmediata, recuperación).

## Valor frente a la competencia

Compite con el streaming y con comprar FLAC sin DRM (Bandcamp, Qobuz).
Bandcamp vende sin protección y funciona porque la gente compra para apoyar
al artista; asume la piratería. El formato debe aportar algo más:
**autenticidad firmada** (frente a canciones falsas generadas con IA),
**coleccionismo** (ediciones numeradas), **reventa y préstamo legales**,
**privacidad** y, sobre todo, **exclusivas** que el artista solo publica
porque están protegidas. Público inicial: superfans, coleccionistas y artistas
con venta directa. Bandcamp podría ser un canal de venta.

## Gobernanza

Especificación y código abiertos, builds reproducibles, una **fundación
neutral** que certifica dispositivos, firma las configuraciones válidas y
revoca las comprometidas, y licencia sin royalties con compromiso de patentes
defensivas (como AV1). Comunicarlo como "propiedad real, sin internet, sin
cuenta y portable" para reducir el rechazo de la comunidad libre al DRM.

## Estado del prototipo

**Fase 1 (N3) terminada y probada con el TPM real** de la máquina de
desarrollo (Ubuntu, Secure Boot activado, TPM 2.0 en `/dev/tpmrm0`, disco
LUKS con contraseña, no con TPM). Resultado de `./demo.sh --tpm-real`:
suena en el dispositivo correcto; fallan la copia a otro dispositivo, la
copia de la clave a otro TPM, la modificación de un byte, el cambio de PCR y
un estreno que exige N2; la marca de agua identifica una grabación analógica
simulada (z ≈ 125 frente a ≈ 4 sin marca).

Detalles de entorno resueltos:
- El usuario necesita estar en el grupo `tss` para usar `/dev/tpmrm0`.
- `pw-play` no acepta PCM crudo por la entrada estándar: `--sonar` usa
  `aplay` y, si no, `pw-play`/`paplay` con un WAV temporal.

Limitaciones conocidas: ver `LEEME.md`.

## Próximos pasos

1. **Fase 2 (N2)**: módulo de kernel que descifra y envía directamente a la
   tarjeta de sonido, sin devolver audio en claro al espacio de usuario.
   Primero en una **máquina virtual** en la máquina de desarrollo (QEMU + OVMF
   con Secure Boot y claves propias vía `sbctl` + swtpm), probando los ataques:
   desactivar Secure Boot, registrar una MOK, cargar un módulo modificado,
   usar `snd-aloop`. **Funciona en la VM** (`n2/demo_vm.sh`; montaje en
   `n2/vm/LEEME.md`): `n2/modulo/signet.ko`, firmado con una MOK de la
   fundación, reproduce un estreno N2 con la marca y resiste esos ataques.
   **Diseño, estado y pendientes en `FASE2.md`**, entre ellos:
   órdenes al TPM cifradas con sesiones HMAC (`CONFIG_TCG_TPM2_HMAC`) y que
   la clave de la canción no salga nunca del kernel (el reproductor solo
   envía el archivo cifrado y recibe un estado).
2. **`PolicyAuthorize` con UKI: funciona en la VM.** Una actualización (UKI
   nueva aprobada por la autoridad) ya no hace perder las compras. N2 sella
   ahora al PCR 11 (firmado) y a los PCR 7 y 14 (fijos). Detalles y
   comparación con Ubuntu (secboot) y Windows (BitLocker) en `FASE2.md`.
   **Siguiente:** revocar estados aprobados antiguos con un contador en NV,
   como secboot, contra la vuelta atrás a una UKI vulnerable. Después, FLAC
   con cifrado selectivo y la llave personal con emparejamiento y
   transferencia.
3. **N1 en QEMU con TrustZone: funciona** (`n1/demo_vm.sh`; montaje en
   `n1/LEEME.md`). TF-A + OP-TEE 4.11 + Linux 7.3.6. La TA de Signet crea
   la clave del dispositivo en el TEE, desenvuelve la licencia, descifra y
   marca dentro del mundo seguro, y saca el audio por la UART segura (el
   «DAC»). Resultados con root en un Linux sin Secure Boot ni lockdown:
   - el audio del «DAC» es el original más la marca (z ≈ 317, y ≈ 122 tras
     la grabación analógica simulada);
   - fallan la trama modificada, las reglas rebajadas, la TA firmada por el
     atacante (OP-TEE solo acepta la clave de la fundación) y leer la memoria
     segura o la UART del DAC («Bus error»).

   Límites de la emulación: la HUK de QEMU es fija, no hay audio seguro real,
   ni arranque seguro del firmware, ni atestación.
4. Fase 3: hardware real (mini PC con fTPM para N2; placa ARM con arranque
   seguro, OP-TEE y audio I2S/SAI asignable al mundo seguro, como una NXP
   i.MX8M, para N1).
5. **Especificación v0.1 (borrador) publicada** en `SPEC.md` (en inglés, CC
   BY 4.0), con vectores de prueba. El 30-11-2026 se cerraron además dos
   huecos de seguridad: N2 comprueba que el TPM es auténtico (EK con
   certificado de un fabricante de confianza; véase `FASE2.md`) y N1 siembra
   el generador de OP-TEE con RNDR (véase `n1/LEEME.md`). Siguiente: revisión
   de seguridad y búsqueda de socios.
6. **N2 completo en la VM (01-12-2026):** lockdown desde el arranque, lecturas
   del TPM autenticadas, fases de systemd, resellado tras actualizaciones de
   dbx (el módulo calcula el PCR 7 previsto), revocación de UKI en dbx y
   autoaprobación de UKI firmadas por la fundación. `n2/demo_vm.sh` pasa
   entera (pasos 0b a 17). Detalles en `FASE2.md` y `SPEC.md`.
