// SPDX-License-Identifier: GPL-2.0
/* Plataforma del núcleo de .signet dentro del kernel. Véase signet_plat.h. */
#include <linux/cred.h>
#include <linux/key.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tpm.h>
#include <linux/tpm_buf.h>
#include <linux/unaligned.h>
#include <crypto/aes.h>
#include <crypto/ecdh.h>
#include <crypto/kpp.h>
#include <crypto/public_key.h>
#include <crypto/sha2.h>
#include <keys/asymmetric-type.h>

#include "signet_plat.h"
#include "signet_raices.h"
#include "signet_tpm.h"
#include "signet_uki.h"

void sl_sha256(const u8 *datos, size_t n, u8 salida[32])
{
	sha256(datos, n, salida);
}

void sl_hmac_sha256(const u8 *clave, size_t nclave, const u8 *datos, size_t n,
		    u8 salida[32])
{
	hmac_sha256_usingrawkey(clave, nclave, datos, n, salida);
}

/* SHA-256 por partes (signet_uki.c: hash Authenticode de una UKI). */
void *sl_sha256_crear(void)
{
	struct sha256_ctx *c = kmalloc(sizeof(*c), GFP_KERNEL);

	if (c)
		sha256_init(c);
	return c;
}

void sl_sha256_mas(void *c, const u8 *datos, size_t n)
{
	sha256_update(c, datos, n);
}

void sl_sha256_acabar(void *c, u8 salida[32])
{
	sha256_final(c, salida);
	kfree_sensitive(c);
}

int sl_aes128_bloque(const u8 clave[16], const u8 entrada[16], u8 salida[16])
{
	struct aes_enckey *k = kmalloc(sizeof(*k), GFP_KERNEL);
	int rc;

	if (!k)
		return -ENOMEM;
	rc = aes_prepareenckey(k, clave, 16);
	if (!rc)
		aes_encrypt(k, salida, entrada);
	kfree_sensitive(k);
	return rc;
}

/* ECDH con la API kpp. El kernel usa x||y big-endian, igual que el TPM. */
int sl_ecdh_p256(const u8 par[64], u8 publica[64], u8 z[32])
{
	struct crypto_kpp *tfm;
	struct kpp_request *req = NULL;
	struct ecdh params = { 0 };	/* sin clave: el kernel genera una */
	struct scatterlist ent, sal;
	DECLARE_CRYPTO_WAIT(espera);
	unsigned int nclave;
	u8 *buf = NULL;
	int rc;

	tfm = crypto_alloc_kpp("ecdh-nist-p256", 0, 0);
	if (IS_ERR(tfm))
		return PTR_ERR(tfm);
	nclave = crypto_ecdh_key_len(&params);
	buf = kzalloc(nclave + 64 + 64 + 32, GFP_KERNEL);	/* clave|pub|par|z */
	req = kpp_request_alloc(tfm, GFP_KERNEL);
	if (!buf || !req) {
		rc = -ENOMEM;
		goto fin;
	}
	rc = crypto_ecdh_encode_key(buf, nclave, &params);
	if (!rc)
		rc = crypto_kpp_set_secret(tfm, buf, nclave);
	if (rc)
		goto fin;
	kpp_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP, crypto_req_done,
				 &espera);

	sg_init_one(&sal, buf + nclave, 64);
	kpp_request_set_input(req, NULL, 0);
	kpp_request_set_output(req, &sal, 64);
	rc = crypto_wait_req(crypto_kpp_generate_public_key(req), &espera);
	if (rc)
		goto fin;
	memcpy(publica, buf + nclave, 64);

	memcpy(buf + nclave + 64, par, 64);
	sg_init_one(&ent, buf + nclave + 64, 64);
	sg_init_one(&sal, buf + nclave + 128, 32);
	kpp_request_set_input(req, &ent, 64);
	kpp_request_set_output(req, &sal, 32);
	rc = crypto_wait_req(crypto_kpp_compute_shared_secret(req), &espera);
	if (!rc)
		memcpy(z, buf + nclave + 128, 32);
fin:
	kpp_request_free(req);
	crypto_free_kpp(tfm);
	kfree_sensitive(buf);
	return rc;
}

int sl_aleatorio(u8 *buf, size_t n)
{
	get_random_bytes(buf, n);
	return 0;
}

/*
 * `transporte` es el tpm_chip, con tpm_try_get_ops() ya hecho por quien llama
 * (así toda la secuencia de órdenes va seguida, sin que se cuele otra).
 */
int sl_transmitir(void *transporte, const u8 *cmd, size_t n, u8 *rsp,
		  size_t cap, size_t *nrsp)
{
	struct tpm_chip *chip = transporte;
	struct tpm_buf *buf;
	ssize_t rc;
	u32 total;

	if (n < 10 || n > PAGE_SIZE / 2)
		return -E2BIG;
	/* El doble de lo necesario: tpm_buf_init no deja claro si cuenta la cabecera. */
	buf = kzalloc(2 * PAGE_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	tpm_buf_init(buf, PAGE_SIZE);
	tpm_buf_reset(buf, get_unaligned_be16(cmd), get_unaligned_be32(cmd + 6));
	tpm_buf_append(buf, cmd + 10, (u16)(n - 10));
	if (buf->flags & TPM_BUF_INVALID) {
		rc = -E2BIG;
		goto fin;
	}
	/* >0 es un código de error del TPM: la respuesta está en el búfer igual. */
	rc = tpm_transmit_cmd(chip, buf, 0, "signet");
	if (rc < 0)
		goto fin;
	total = get_unaligned_be32(buf->data + 2);
	if (total < 10 || total > cap || total > PAGE_SIZE) {
		rc = -EPROTO;
		goto fin;
	}
	memcpy(rsp, buf->data, total);
	*nrsp = total;
	rc = 0;
fin:
	kfree_sensitive(buf);
	return rc;
}

void sl_borrar(void *p, size_t n)
{
	memzero_explicit(p, n);
}

/*
 * Cadena de la EK con los anillos de claves del kernel, como haría
 * «keyctl restrict_keyring ... key_or_keyring:<raíces>:chain»: un anillo con
 * las raíces y otro, restringido, que solo admite certificados firmados por
 * una raíz o por un certificado que ya esté en él. Si la EK entra, la cadena
 * es buena. Los anillos no están enlazados a ningún otro y se revocan al final.
 */
static struct key *anillo_nuevo(const char *nombre)
{
	return keyring_alloc(nombre, GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
			     current_cred(), KEY_POS_ALL | KEY_USR_VIEW,
			     KEY_ALLOC_NOT_IN_QUOTA, NULL, NULL);
}

static key_ref_t anadir_cert(struct key *anillo, const struct sl_der *c)
{
	return key_create_or_update(make_key_ref(anillo, true), "asymmetric", NULL,
				    c->p, c->n, KEY_POS_ALL | KEY_USR_VIEW,
				    KEY_ALLOC_NOT_IN_QUOTA);
}

static void anillo_fuera(struct key *anillo)
{
	if (IS_ERR_OR_NULL(anillo))
		return;
	key_revoke(anillo);
	key_put(anillo);
}

int sl_verificar_ek(const struct sl_der *ek, const struct sl_der *cadena,
		    int ncadena, u8 xy[64])
{
	bool puesto[SL_MAX_CADENA] = { 0 };
	const struct public_key *pk;
	struct key *raices, *anillo = NULL;
	char restriccion[48];
	int i, pasada, rc;
	key_ref_t r;

	raices = anillo_nuevo(".signet_raices_tpm");
	if (IS_ERR(raices))
		return PTR_ERR(raices);
	for (i = 0; i < ARRAY_SIZE(signet_raices); i++) {
		r = anadir_cert(raices, &signet_raices[i]);
		if (IS_ERR(r))
			pr_warn("signet: raíz de TPM %d no válida (%ld)\n", i, PTR_ERR(r));
		else
			key_ref_put(r);
	}
	anillo = anillo_nuevo(".signet_ek");
	if (IS_ERR(anillo)) {
		rc = PTR_ERR(anillo);
		goto fin;
	}
	snprintf(restriccion, sizeof(restriccion), "key_or_keyring:%d:chain",
		 key_serial(raices));
	rc = keyring_restrict(make_key_ref(anillo, true), "asymmetric", restriccion);
	if (rc)
		goto fin;
	/* Intermedios en cualquier orden: cada pasada añade los que ya se pueden
	 * comprobar con lo que hay. */
	for (pasada = 0; pasada < ncadena && ncadena <= SL_MAX_CADENA; pasada++) {
		for (i = 0; i < ncadena; i++) {
			if (puesto[i])
				continue;
			r = anadir_cert(anillo, &cadena[i]);
			if (!IS_ERR(r)) {
				puesto[i] = true;
				key_ref_put(r);
			}
		}
	}
	r = anadir_cert(anillo, ek);
	if (IS_ERR(r)) {
		rc = SL_E_CADENA;
		goto fin;
	}
	pk = asymmetric_key_public_key(key_ref_to_ptr(r));
	/* Clave ECC P-256 sin comprimir: 0x04 || x || y. */
	if (pk && pk->pkey_algo && !strcmp(pk->pkey_algo, "ecdsa-nist-p256") &&
	    pk->keylen == 65 && ((u8 *)pk->key)[0] == 0x04) {
		memcpy(xy, (u8 *)pk->key + 1, 64);
		rc = 0;
	} else {
		rc = SL_E_CADENA;
	}
	key_ref_put(r);
fin:
	anillo_fuera(anillo);
	anillo_fuera(raices);
	return rc;
}
