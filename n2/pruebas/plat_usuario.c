// SPDX-License-Identifier: GPL-2.0
/*
 * Plataforma de espacio de usuario para probar el núcleo de signet.ko contra
 * swtpm: OpenSSL para la criptografía y un socket TCP para el TPM.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "signet_plat.h"

void sl_sha256(const u8 *datos, size_t n, u8 salida[32])
{
	EVP_Digest(datos, n, salida, NULL, EVP_sha256(), NULL);
}

void sl_hmac_sha256(const u8 *clave, size_t nclave, const u8 *datos, size_t n,
		    u8 salida[32])
{
	static const u8 vacio[1];
	unsigned int len = 32;

	HMAC(EVP_sha256(), nclave ? clave : vacio, (int)nclave, datos, n,
	     salida, &len);
}

int sl_aes128_bloque(const u8 clave[16], const u8 entrada[16], u8 salida[16])
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int len = 0, ok;

	ok = c && EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, clave, NULL) &&
	     EVP_CIPHER_CTX_set_padding(c, 0) &&
	     EVP_EncryptUpdate(c, salida, &len, entrada, 16) && len == 16;
	EVP_CIPHER_CTX_free(c);
	return ok ? 0 : -EIO;
}

int sl_ecdh_p256(const u8 par[64], u8 publica[64], u8 z[32])
{
	EVP_PKEY *mia = NULL, *otra = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	OSSL_PARAM params[3];
	u8 punto[65];
	size_t n = sizeof(punto), nz = 32;
	int rc = -EIO;

	mia = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
	if (!mia ||
	    !EVP_PKEY_get_octet_string_param(mia, OSSL_PKEY_PARAM_PUB_KEY,
					     punto, sizeof(punto), &n) ||
	    n != 65 || punto[0] != 4)
		goto fin;
	memcpy(publica, punto + 1, 64);

	punto[0] = 4;
	memcpy(punto + 1, par, 64);
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
						     "prime256v1", 0);
	params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
						      punto, 65);
	params[2] = OSSL_PARAM_construct_end();
	ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (!ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &otra, EVP_PKEY_PUBLIC_KEY, params) <= 0)
		goto fin;
	EVP_PKEY_CTX_free(ctx);
	ctx = EVP_PKEY_CTX_new(mia, NULL);
	if (!ctx || EVP_PKEY_derive_init(ctx) <= 0 ||
	    EVP_PKEY_derive_set_peer(ctx, otra) <= 0 ||
	    EVP_PKEY_derive(ctx, z, &nz) <= 0 || nz != 32)
		goto fin;
	rc = 0;
fin:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(mia);
	EVP_PKEY_free(otra);
	return rc;
}

int sl_aleatorio(u8 *buf, size_t n)
{
	return RAND_bytes(buf, (int)n) == 1 ? 0 : -EIO;
}

static int todo(int fd, u8 *b, size_t n, int escribir)
{
	while (n) {
		ssize_t r = escribir ? write(fd, b, n) : read(fd, b, n);

		if (r <= 0)
			return -EIO;
		b += r;
		n -= (size_t)r;
	}
	return 0;
}

/*
 * `transporte` apunta a un int: >0 es el puerto TCP de swtpm; <0 es -fd de un
 * dispositivo TPM ya abierto (/dev/tpmrm0), que responde con un solo read().
 */
int sl_transmitir(void *transporte, const u8 *cmd, size_t n, u8 *rsp,
		  size_t cap, size_t *nrsp)
{
	int puerto = *(int *)transporte, fd, rc;
	ssize_t r;

	if (puerto < 0) {
		if (write(-puerto, cmd, n) != (ssize_t)n)
			return -EIO;
		r = read(-puerto, rsp, cap);
		if (r < 10)
			return -EIO;
		*nrsp = (size_t)r;
		return 0;
	}
	struct sockaddr_in dir = { .sin_family = AF_INET,
				   .sin_port = htons(puerto) };
	u32 total;

	dir.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&dir, sizeof(dir))) {
		if (fd >= 0)
			close(fd);
		return -ECONNREFUSED;
	}
	rc = todo(fd, (u8 *)cmd, n, 1);
	if (!rc)
		rc = todo(fd, rsp, 10, 0);
	if (!rc) {
		total = (u32)rsp[2] << 24 | (u32)rsp[3] << 16 |
			(u32)rsp[4] << 8 | rsp[5];
		if (total < 10 || total > cap)
			rc = -EPROTO;
		else
			rc = todo(fd, rsp + 10, total - 10, 0);
		*nrsp = total;
	}
	close(fd);
	return rc;
}

void sl_borrar(void *p, size_t n)
{
	explicit_bzero(p, n);
}
