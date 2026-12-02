# Raíces e intermedios de fabricantes de TPM

Certificados públicos para comprobar la EK de TPM reales. `signet.ko` y las
pruebas solo aceptan una EK cuya cadena llega a una raíz compilada en ellos.

| Archivo | Qué es | De dónde |
|---|---|---|
| `microsoft_pluton_root_ca_2021.pem` | Raíz de Microsoft Pluton (P-384, hasta 2046). SHA-256 `32:AB:5F:E7:…:D3:91:6E` | `http://www.microsoft.com/pkiops/certs/Microsoft%20Pluton%20Root%20CA%202021.crt` |
| `intermedios/microsoft_pluton_policy_ca_a.pem` | Intermedio de Microsoft, firmado por la raíz | `http://www.microsoft.com/pkiops/certs/Microsoft%20Pluton%20Policy%20CA%20A.crt` |
| `intermedios/amd_pluton_factory_device_ek_ica_dfid00a70f00.pem` | Intermedio de AMD para esta familia de procesadores (DFID 00A70F00) | `https://ftpm.amd.com/hsp/ica/00A70F00-device.crt` |

La cadena de un Pluton de AMD: EK (NV `0x01C0000A`) → intermedio del
dispositivo (NV `0x01C00100`) → intermedio de AMD → Policy CA A → raíz. Los
dos intermedios del medio no están en el TPM; se dan de disco y se comprueban
igual que el resto (no hace falta fiarse de ellos).

Las URL salen de la extensión «Authority Information Access» de cada
certificado. Se descargaron el 02-12-2026.
