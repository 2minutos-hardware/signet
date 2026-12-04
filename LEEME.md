# Signet — fase 1 (nivel N3)

Documentación en español de la fase 1. Para la visión general en inglés, véase
`README.md`; para N2 y N1, `FASE2.md` y `n1/LEEME.md`.

Demostración del formato de música en propiedad: la
canción se cifra una vez, se sella en el «dialecto» del TPM de cada
comprador, solo suena en ese dispositivo y con el sistema intacto, y lo que
sale por los altavoces lleva una marca de agua del dispositivo.

## Qué demuestra `demo.sh`

| Paso | Resultado esperado |
|---|---|
| La discográfica cifra la canción **una sola vez** | La clave queda solo en el "HSM" |
| Ana compra: se sella para el TPM de **su** dispositivo | El audio no se toca, solo se añade la licencia |
| Ana reproduce | ✅ Suena |
| Bruno copia el archivo a su dispositivo | ❌ Su TPM no puede abrir la licencia |
| Bruno copia también la clave del dispositivo de Ana | ❌ Su TPM no puede cargarla: pertenece a otro TPM |
| Se modifica un byte del archivo | ❌ Firma no válida |
| El sistema de Ana cambia (PCR alterado) | ❌ El TPM se niega; al restaurarlo vuelve a sonar |
| Un estreno exige nivel N2 | ❌ Este reproductor es N3 |
| Se graba la salida analógica y se filtra | 🔎 La marca de agua identifica el dispositivo de Ana |

## Ejecutarlo en vuestra máquina Ubuntu con el TPM real

```bash
sudo apt install tpm2-tools swtpm swtpm-tools python3-numpy python3-cryptography

# Desde la raíz del repositorio.
# Acceso al TPM sin sudo (luego cerrad sesión y volved a entrar):
sudo usermod -aG tss $USER

./demo.sh --tpm-real     # A = TPM real (/dev/tpmrm0), B = TPM simulado
./demo.sh                # o los dos simulados
```

Para oírla por los altavoces en lugar de generar un WAV:

```bash
python3 -m signet reproducir demo_salida/cancion_ana.signet \
  --dispositivo demo_salida/dispositivo_A \
  --confianza demo_salida/discografica/firma.pub --sonar
```

### Qué toca en el TPM real (y qué no)

- **Nada persistente.** La clave primaria se regenera cada vez (es determinista)
  y la clave del dispositivo se guarda en `demo_salida/dispositivo_A/clave.priv`,
  cifrada por vuestro TPM: fuera de él no sirve.
- **Solo altera el PCR 23**, reservado para aplicaciones; la demo lo restaura y,
  en cualquier caso, vuelve a cero al reiniciar.
- La clave se liga a los **PCR 7 y 23**. El PCR 7 refleja el estado de Secure
  Boot: si desactiváis Secure Boot o registráis una clave MOK, el dispositivo A
  dejará de poder abrir sus canciones (es lo esperado). Basta con volver a
  crear el dispositivo.
- Se supone que la jerarquía *owner* del TPM no tiene contraseña (lo normal en
  Linux). Si `tpm2_createprimary` falla con un error de autorización, decídmelo.

## Estructura

| Archivo | Papel |
|---|---|
| `signet/formato.py` | El archivo Signet: cabecera, licencia, tramas AES-256-GCM, firma Ed25519 |
| `signet/tpm.py` | Clave del dispositivo ligada a PCR y desenvolvimiento con política (tpm2-tools) |
| `signet/marca.py` | Marca de agua (casillas tiempo-frecuencia), su detector y la simulación de grabación analógica |
| `marca/` | Banco de pruebas de la marca con música real (`descargar_musica.py`, `banco.py`) |
| `signet/__main__.py` | Órdenes: `discografica`, `dispositivo`, `masterizar`, `vender`, `reproducir`, `inspeccionar`, `grabar`, `detectar`, `pcr` |
| `demo.sh` | La demostración completa |

## Limitaciones

Del reproductor N3 de esta fase (resueltas en los niveles siguientes):

- **Corre en espacio de usuario** y escribe el audio en claro (aquí, en un WAV
  que hace de «tarjeta de sonido»). Sirve para demostrar el formato, **no**
  como protección real. N2 (módulo de kernel, Secure Boot y lockdown) y N1
  (TrustZone con OP-TEE) ya existen como prototipos: véanse `FASE2.md` y
  `n1/LEEME.md`.
- **Sella a PCR exactos** (7 y 23), sin `PolicyAuthorize`: una actualización
  de BIOS que cambie el PCR 7 invalidaría las licencias. N2 ya no tiene este
  problema: usa `PolicyAuthorize` con UKI aprobadas por la autoridad y un
  contador NV para revocar versiones antiguas.

Del proyecto en general (todavía pendientes en todos los niveles):

- FLAC sin pérdidas con cifrado selectivo (la cabecera de cada trama en
  claro y autenticada, el resto cifrado), decodificado dentro del kernel (N2)
  y del TEE (N1) con un decodificador propio. Sin códec con pérdidas (Opus).
- Sin **atestación**: la tienda confía en la clave pública que le dan, sin
  comprobar que viene de un TPM o un TEE auténtico.
- Sin **llave personal**, emparejamiento de varios dispositivos, transferencia
  ni contador antirrepetición para las transferencias.
- Una sola firma (la discográfica también hace de tienda).
- La marca de agua (casillas tiempo-frecuencia, ±1 dB) aguanta con música
  real la grabación analógica, MP3, AAC, Opus hasta 32 kbit/s, el remuestreo,
  cambios de velocidad y tempo de unos pocos por ciento y los recortes
  (`marca/banco.py`), pero falta comprobar de oído que no se nota, y no
  aguanta promediar copias de tres dispositivos o más.
