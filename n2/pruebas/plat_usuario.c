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
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include "signet_plat.h"
#ifdef SIGNET_RAICES_ARCHIVO		/* otras raíces (prueba en un TPM de verdad) */
#include SIGNET_RAICES_ARCHIVO
#else
#include "signet_raices.h"
#endif
#include "signet_tpm.h"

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
 * SIGNET_INTERPOSITOR=lecturas: cambia el último byte de las respuestas de
 * NV_Read (el contador) y PCR_Read, para que el módulo se salte una
 * revocación o dé por buenas unas medidas que no lo son.
 */
static void falsear_lectura(const u8 *cmd, size_t n, u8 *rsp, size_t nrsp)
{
	u32 cc, np;

	if (n < 10 || nrsp < 14 || rsp[0] != 0x80 || rsp[1] != 0x02 ||
	    rsp[6] | rsp[7] | rsp[8] | rsp[9])
		return;
	cc = (u32)cmd[6] << 24 | (u32)cmd[7] << 16 | (u32)cmd[8] << 8 | cmd[9];
	if (cc != 0x14E && cc != 0x17E)
		return;
	/* De NV_Read, solo el contador (nvIndex, segundo handle). */
	if (cc == 0x14E && (n < 18 || cmd[14] != 0x01 || cmd[15] != 0x81 ||
			    cmd[16] != 0xA1 || cmd[17] != 0x10))
		return;
	np = (u32)rsp[10] << 24 | (u32)rsp[11] << 16 | (u32)rsp[12] << 8 | rsp[13];
	if (!np || 14 + (size_t)np > nrsp)
		return;
	rsp[14 + np - 1] ^= 0x01;
	fprintf(stderr, "  [interpuesto en el bus] cambio la respuesta de %s\n",
		cc == 0x14E ? "NV_Read" : "PCR_Read");
}

/*
 * Ataque de prueba (SIGNET_INTERPOSITOR=ek): alguien interpuesto en el bus del
 * TPM cambia la EK que devuelve CreatePrimary por una clave suya, para poder
 * descifrar la sal de las sesiones y, con ella, todo lo que viaja cifrado.
 */
static void interponer(const u8 *cmd, size_t n, u8 *rsp, size_t nrsp)
{
	static u8 suya[64];
	static int hecha;
	const char *modo = getenv("SIGNET_INTERPOSITOR");
	size_t i = 20;		/* cabecera, handle, paramSize y tamaño de TPM2B_PUBLIC */
	BIGNUM *x = NULL, *y = NULL;
	EVP_PKEY *k;

	if (modo && !strcmp(modo, "lecturas")) {
		falsear_lectura(cmd, n, rsp, nrsp);
		return;
	}

	if (!modo || strcmp(modo, "ek") || n < 14 || nrsp < 20 ||
	    rsp[6] | rsp[7] | rsp[8] | rsp[9] ||			/* rc != 0 */
	    cmd[6] | cmd[7] || cmd[8] != 0x01 || cmd[9] != 0x31 ||	/* CreatePrimary */
	    cmd[10] != 0x40 || cmd[11] || cmd[12] || cmd[13] != 0x0b)	/* endorsement */
		return;
	if (!hecha) {
		k = EVP_EC_gen("P-256");
		if (!k || !EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_EC_PUB_X, &x) ||
		    !EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_EC_PUB_Y, &y))
			abort();
		BN_bn2binpad(x, suya, 32);
		BN_bn2binpad(y, suya + 32, 32);
		BN_free(x);
		BN_free(y);
		EVP_PKEY_free(k);
		hecha = 1;
	}
	/* tipo, nameAlg, atributos, authPolicy, simétrico, esquema, curva, kdf */
	i += 8;
	i += 2 + (rsp[i] << 8 | rsp[i + 1]);
	i += (rsp[i] << 8 | rsp[i + 1]) == 0x0010 ? 2 : 6;
	i += (rsp[i] << 8 | rsp[i + 1]) == 0x0010 ? 2 : 4;
	i += 2;
	i += (rsp[i] << 8 | rsp[i + 1]) == 0x0010 ? 2 : 4;
	if (i + 2 + 32 + 2 + 32 > nrsp)
		return;
	memcpy(rsp + i + 2, suya, 32);
	memcpy(rsp + i + 2 + 32 + 2, suya + 32, 32);
	fprintf(stderr, "  [interpuesto en el bus] cambio la EK del TPM por la mía\n");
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
		interponer(cmd, n, rsp, *nrsp);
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
	if (!rc)
		interponer(cmd, n, rsp, *nrsp);
	return rc;
}

void sl_borrar(void *p, size_t n)
{
	explicit_bzero(p, n);
}

/* La misma comprobación que hace el kernel con sus anillos de claves. */
int sl_verificar_ek(const struct sl_der *ek, const struct sl_der *cadena,
		    int ncadena, u8 xy[64])
{
	X509_STORE *almacen = X509_STORE_new();
	STACK_OF(X509) *intermedios = sk_X509_new_null();
	X509_STORE_CTX *ctx = X509_STORE_CTX_new();
	X509 *hoja = NULL, *c;
	BIGNUM *x = NULL, *y = NULL;
	const unsigned char *p;
	EVP_PKEY *clave;
	char curva[32];
	size_t i;
	int rc = SL_E_CADENA;

	if (!almacen || !intermedios || !ctx)
		goto fin;
	for (i = 0; i < sizeof(signet_raices) / sizeof(signet_raices[0]); i++) {
		p = signet_raices[i].p;
		c = d2i_X509(NULL, &p, signet_raices[i].n);
		if (c) {
			X509_STORE_add_cert(almacen, c);
			X509_free(c);
		}
	}
	for (i = 0; i < (size_t)ncadena; i++) {
		p = cadena[i].p;
		c = d2i_X509(NULL, &p, cadena[i].n);
		if (c)
			sk_X509_push(intermedios, c);
	}
	p = ek->p;
	hoja = d2i_X509(NULL, &p, ek->n);
	if (!hoja || X509_STORE_CTX_init(ctx, almacen, hoja, intermedios) != 1 ||
	    X509_verify_cert(ctx) != 1)
		goto fin;
	clave = X509_get0_pubkey(hoja);
	if (!clave || EVP_PKEY_get_base_id(clave) != EVP_PKEY_EC ||
	    !EVP_PKEY_get_utf8_string_param(clave, OSSL_PKEY_PARAM_GROUP_NAME,
					    curva, sizeof(curva), NULL) ||
	    strcmp(curva, "prime256v1") ||
	    !EVP_PKEY_get_bn_param(clave, OSSL_PKEY_PARAM_EC_PUB_X, &x) ||
	    !EVP_PKEY_get_bn_param(clave, OSSL_PKEY_PARAM_EC_PUB_Y, &y) ||
	    BN_bn2binpad(x, xy, 32) != 32 || BN_bn2binpad(y, xy + 32, 32) != 32)
		goto fin;
	rc = 0;
fin:
	BN_free(x);
	BN_free(y);
	X509_free(hoja);
	sk_X509_pop_free(intermedios, X509_free);
	X509_STORE_CTX_free(ctx);
	X509_STORE_free(almacen);
	return rc;
}
