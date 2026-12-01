// SPDX-License-Identifier: GPL-2.0
/*
 * Prueba de signet_uki.c en espacio de usuario:
 *
 *   prueba_uki UKI.efi
 *
 * Imprime el hash Authenticode, el PCR 11 en enter-initrd, la versión de la
 * sección .signet y si el hash que cubre la firma PKCS#7 es el calculado.
 */
#include <openssl/evp.h>
#include <openssl/pkcs7.h>
#include <stdio.h>
#include <stdlib.h>

#include "signet_uki.h"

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

static void hex(const char *que, const u8 *b, size_t n)
{
	printf("%s ", que);
	while (n--)
		printf("%02x", *b++);
	printf("\n");
}

int main(int argc, char **argv)
{
	FILE *f = argc == 2 ? fopen(argv[1], "rb") : NULL;
	const unsigned char *p;
	const u8 *firmado;
	struct sl_uki u;
	PKCS7 *p7;
	size_t n;
	u8 *pe;
	int rc;

	if (!f)
		return 2;
	pe = malloc(256 << 20);
	n = fread(pe, 1, 256 << 20, f);
	fclose(f);
	rc = sl_uki_examinar(pe, n, &u);
	printf("examinar %d\n", rc);
	hex("authenticode", u.authenticode, 32);
	hex("pcr11", u.pcr11, 32);
	printf("version %u\n", u.version);
	if (!u.firma)
		return 1;
	p = u.firma;
	p7 = d2i_PKCS7(NULL, &p, (long)u.nfirma);
	if (!p7 || !PKCS7_type_is_signed(p7) ||
	    p7->d.sign->contents->d.other->type != V_ASN1_SEQUENCE) {
		printf("firma: no es PKCS#7 SignedData con contenido\n");
		return 1;
	}
	{
		ASN1_STRING *s = p7->d.sign->contents->d.other->value.sequence;

		rc = sl_uki_hash_firmado(ASN1_STRING_get0_data(s),
					 (size_t)ASN1_STRING_length(s), &firmado);
	}
	printf("firmado %s\n", rc ? "no se entiende" :
	       !memcmp(firmado, u.authenticode, 32) ? "coincide" : "NO coincide");
	return 0;
}
