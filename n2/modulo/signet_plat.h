/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Capa de plataforma del núcleo de .signet.
 *
 * El núcleo (signet_tpm.c, signet_marca.c) es C portable: se compila dentro del
 * kernel (signet.ko) y también en espacio de usuario para probarlo contra swtpm
 * (n2/pruebas). Cada plataforma implementa estas funciones:
 *   kernel:  signet_plat_kernel.c  (sha256/hmac/aes de lib/crypto, kpp ecdh,
 *                                  tpm_transmit_cmd)
 *   usuario: n2/pruebas/plat_usuario.c (OpenSSL y un socket TCP a swtpm)
 */
#ifndef SIGNET_PLAT_H
#define SIGNET_PLAT_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#include <linux/errno.h>
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef SIGNET_TA		/* la TA de OP-TEE (n1/ta) no tiene errno.h */
#include <errno.h>
#endif
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
#endif

/* Para que funciones con búferes grandes no se metan en otras (pila del kernel). */
#ifdef __KERNEL__
#define SL_NOINLINE noinline
#else
#define SL_NOINLINE __attribute__((noinline))
#endif

void sl_sha256(const u8 *datos, size_t n, u8 salida[32]);
void sl_hmac_sha256(const u8 *clave, size_t nclave, const u8 *datos, size_t n,
		    u8 salida[32]);
/* Cifra un bloque AES-128 (el modo CFB lo monta el núcleo encima). */
int sl_aes128_bloque(const u8 clave[16], const u8 entrada[16], u8 salida[16]);
/*
 * ECDH efímero en P-256 contra el punto `par` (x||y, big-endian).
 * Devuelve el punto público efímero en `publica` y la coordenada x del
 * secreto compartido en `z`.
 */
int sl_ecdh_p256(const u8 par[64], u8 publica[64], u8 z[32]);
int sl_aleatorio(u8 *buf, size_t n);
/*
 * Envía una orden al TPM. Devuelve <0 (errno) si falla el transporte; en otro
 * caso 0 y la respuesta completa (cabecera incluida) en `rsp`.
 */
int sl_transmitir(void *transporte, const u8 *cmd, size_t n, u8 *rsp,
		  size_t cap, size_t *nrsp);
void sl_borrar(void *p, size_t n);

/* Un certificado X.509 en DER. */
struct sl_der {
	const u8 *p;
	size_t n;
};
/*
 * Comprueba que el certificado de la EK lleva, por los intermedios de
 * `cadena` (en cualquier orden), a una de las raíces de fabricantes de TPM
 * compiladas (signet_raices.h), y devuelve su clave ECC P-256 (x||y).
 * 0 si vale; SL_E_CADENA (-EKEYREJECTED) si no.
 */
int sl_verificar_ek(const struct sl_der *ek, const struct sl_der *cadena,
		    int ncadena, u8 xy[64]);

#endif
