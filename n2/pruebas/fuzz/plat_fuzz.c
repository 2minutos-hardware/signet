// SPDX-License-Identifier: GPL-2.0
/*
 * Capa de plataforma para los arneses de fuzzing: la criptografía, con
 * OpenSSL; lo que no hace falta probar (ECDH, la cadena de la EK, el azar), con
 * valores fijos; y el TPM, con las respuestas que da el fuzzer.
 */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdlib.h>
#include "signet_plat.h"
#include "fuzz.h"

void sl_sha256(const u8 *datos, size_t n, u8 salida[32])
{
	unsigned int l = 32;

	EVP_Digest(datos, n, salida, &l, EVP_sha256(), NULL);
}

void *sl_sha256_crear(void)
{
	EVP_MD_CTX *c = EVP_MD_CTX_new();

	if (c)
		EVP_DigestInit_ex(c, EVP_sha256(), NULL);
	return c;
}

void sl_sha256_mas(void *c, const u8 *datos, size_t n)
{
	EVP_DigestUpdate(c, datos, n);
}

void sl_sha256_acabar(void *c, u8 salida[32])
{
	unsigned int l = 32;

	EVP_DigestFinal_ex(c, salida, &l);
	EVP_MD_CTX_free(c);
}

void sl_hmac_sha256(const u8 *clave, size_t nclave, const u8 *datos, size_t n, u8 salida[32])
{
	unsigned int l = 32;

	HMAC(EVP_sha256(), clave, (int)nclave, datos, n, salida, &l);
}

int sl_aes128_bloque(const u8 clave[16], const u8 entrada[16], u8 salida[16])
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int l = 0;

	EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, clave, NULL);
	EVP_CIPHER_CTX_set_padding(c, 0);
	EVP_EncryptUpdate(c, salida, &l, entrada, 16);
	EVP_CIPHER_CTX_free(c);
	return 0;
}

int sl_ecdh_p256(const u8 par[64], u8 publica[64], u8 z[32])
{
	memset(publica, 0x22, 64);
	memset(z, 0x33, 32);
	return 0;
}

int sl_aleatorio(u8 *buf, size_t n)
{
	static u8 c;

	while (n--)
		*buf++ = c++;
	return 0;
}

void sl_borrar(void *p, size_t n)
{
	memset(p, 0, n);
}

int sl_verificar_ek(const struct sl_der *ek, const struct sl_der *cadena,
		    int ncadena, u8 xy[64])
{
	memset(xy, 0x11, 64);		/* la EK «certificada»: el fuzzer la puede imitar */
	return 0;
}

/* El TPM falso: cada respuesta es u16 (big-endian) de longitud y sus bytes. */
int sl_transmitir(void *transporte, const u8 *cmd, size_t n, u8 *rsp, size_t cap,
		  size_t *nrsp)
{
	struct fuzz_tpm *f = transporte;
	size_t l;

	if (f->n - f->pos < 2)
		return -5;			/* -EIO: se acabaron las respuestas */
	l = (size_t)f->datos[f->pos] << 8 | f->datos[f->pos + 1];
	f->pos += 2;
	if (l > f->n - f->pos)
		l = f->n - f->pos;
	if (l > cap)
		return -5;
	memcpy(rsp, f->datos + f->pos, l);
	f->pos += l;
	*nrsp = l;
	return 0;
}
