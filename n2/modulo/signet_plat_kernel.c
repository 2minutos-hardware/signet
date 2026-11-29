// SPDX-License-Identifier: GPL-2.0
/* Plataforma del núcleo de .signet dentro del kernel. Véase signet_plat.h. */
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
#include <crypto/sha2.h>

#include "signet_plat.h"

void sl_sha256(const u8 *datos, size_t n, u8 salida[32])
{
	sha256(datos, n, salida);
}

void sl_hmac_sha256(const u8 *clave, size_t nclave, const u8 *datos, size_t n,
		    u8 salida[32])
{
	hmac_sha256_usingrawkey(clave, nclave, datos, n, salida);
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
