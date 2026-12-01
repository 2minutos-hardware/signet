/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Autoaprobación de UKI: en lugar de que la autoridad firme el PCR 11 de cada
 * UKI con systemd-measure, el módulo aprueba él mismo las UKI que vienen
 * firmadas (Authenticode, como para Secure Boot) por la clave compilada en él.
 * De la UKI saca:
 *   - su hash Authenticode, que tiene que ser el que cubre la firma PKCS#7;
 *   - el PCR 11 que dejará en "enter-initrd", calculado como systemd-stub
 *     (nombre y contenido de cada sección medida, en el orden de systemd);
 *   - su versión, de la sección ".signet" ("version=N"), que firma la misma
 *     firma, para el umbral de revocación (base + versión).
 */
#ifndef SIGNET_UKI_H
#define SIGNET_UKI_H

#include "signet_plat.h"

struct sl_uki {
	u8 authenticode[32];
	const u8 *firma;	/* PKCS#7 SignedData (DER), dentro del PE */
	size_t nfirma;
	u8 pcr11[32];		/* PCR 11 en enter-initrd */
	u32 version;
};

/* SHA-256 por partes (lo da la plataforma). */
void *sl_sha256_crear(void);
void sl_sha256_mas(void *c, const u8 *datos, size_t n);
void sl_sha256_acabar(void *c, u8 salida[32]);

/* Examina la UKI (PE32+). 0, o -EINVAL si no es una UKI que se sepa medir. */
int sl_uki_examinar(const u8 *pe, size_t n, struct sl_uki *u);

/*
 * Del contenido firmado de una firma Authenticode (SpcIndirectDataContent),
 * el hash SHA-256 de la imagen. 0, o -EBADMSG.
 */
int sl_uki_hash_firmado(const u8 *c, size_t n, const u8 **hash);

#endif
