// SPDX-License-Identifier: GPL-2.0
/* Registro de eventos del firmware y PCR 7 previsto. Véase signet_registro.h. */
#include "signet_registro.h"

#define EV_NO_ACTION			0x00000003
#define EV_EFI_VARIABLE_DRIVER_CONFIG	0x80000001
#define ALG_SHA256			0x000B
#define MAX_ALGS			8

/* d719b2cb-3d3a-4596-a3bc-dad00e67656f, con los tres primeros campos en
 * little-endian, como un EFI_GUID en memoria. */
const u8 sl_guid_db[16] = {
	0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45,
	0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
};

static u16 le16(const u8 *p)
{
	return (u16)(p[0] | p[1] << 8);
}

static u32 le32(const u8 *p)
{
	return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
}

static u64 le64(const u8 *p)
{
	return (u64)le32(p) | (u64)le32(p + 4) << 32;
}

static void pon_le64(u8 *p, u64 v)
{
	int i;

	for (i = 0; i < 8; i++)
		p[i] = (u8)(v >> (8 * i));
}

/* ¿Es `ev` (UEFI_VARIABLE_DATA) la variable dbx del GUID de db? */
static int es_dbx(const u8 *ev, size_t n, const u8 **datos, size_t *ndatos)
{
	u64 nnombre, nd;

	if (n < 32 || memcmp(ev, sl_guid_db, 16))
		return 0;
	nnombre = le64(ev + 16);
	nd = le64(ev + 24);
	if (nnombre != 3 || n != 32 + 6 + nd ||
	    memcmp(ev + 32, "d\0b\0x\0", 6))
		return 0;
	*datos = ev + 38;
	*ndatos = (size_t)nd;
	return 1;
}

/*
 * Resumen del evento de dbx con otros datos: SHA-256 de todo el
 * UEFI_VARIABLE_DATA (GUID, longitudes, nombre y datos), como mide el firmware
 * las variables de configuración de Secure Boot.
 */
static int resumen_dbx(const u8 *dbx, size_t ndbx, u8 resumen[32])
{
	static u8 b[64 * 1024];		/* dbx de Microsoft: unos 21 KB */
	static const u8 nombre[6] = { 'd', 0, 'b', 0, 'x', 0 };

	if (ndbx > sizeof(b) - 38)
		return -E2BIG;
	memcpy(b, sl_guid_db, 16);
	pon_le64(b + 16, 3);
	pon_le64(b + 24, ndbx);
	memcpy(b + 32, nombre, 6);
	memcpy(b + 38, dbx, ndbx);
	sl_sha256(b, 38 + ndbx, resumen);
	return 0;
}

int sl_registro_pcr(const u8 *reg, size_t n, unsigned int pcr,
		    const u8 *dbx, size_t ndbx, u8 valor[32],
		    const u8 **dbx_medido, size_t *ndbx_medido)
{
	u16 alg[MAX_ALGS], tam[MAX_ALGS];
	u32 nalgs, i, tipo, cuenta, tam_ev, ind;
	size_t p, tam_spec;
	u8 b[64];
	int rc;

	memset(valor, 0, 32);
	if (dbx_medido)
		*dbx_medido = NULL;
	if (ndbx_medido)
		*ndbx_medido = 0;

	/* Primer evento, en formato SHA-1: «Spec ID Event03» con los algoritmos. */
	if (n < 32 + 4 + 16 + 8 + 4)
		return -EBADMSG;
	tam_spec = le32(reg + 28);
	if (le32(reg + 4) != EV_NO_ACTION || 32 + tam_spec > n || tam_spec < 28 ||
	    memcmp(reg + 32, "Spec ID Event03", 16))
		return -EBADMSG;
	nalgs = le32(reg + 32 + 24);
	if (nalgs == 0 || nalgs > MAX_ALGS || 28 + 4 * (size_t)nalgs > tam_spec)
		return -EBADMSG;
	for (i = 0; i < nalgs; i++) {
		alg[i] = le16(reg + 32 + 28 + 4 * i);
		tam[i] = le16(reg + 32 + 28 + 4 * i + 2);
	}
	p = 32 + tam_spec;

	/* Eventos TCG_PCR_EVENT2. */
	while (p + 12 <= n) {
		const u8 *resumen = NULL, *ev;

		ind = le32(reg + p);
		tipo = le32(reg + p + 4);
		cuenta = le32(reg + p + 8);
		if (ind == 0xffffffff || cuenta == 0)	/* relleno al final */
			break;
		if (cuenta > MAX_ALGS)
			return -EBADMSG;
		p += 12;
		for (i = 0; i < cuenta; i++) {
			u32 j;
			u16 a;

			if (p + 2 > n)
				return -EBADMSG;
			a = le16(reg + p);
			for (j = 0; j < nalgs && alg[j] != a; j++)
				;
			if (j == nalgs || p + 2 + tam[j] > n)
				return -EBADMSG;
			if (a == ALG_SHA256 && tam[j] == 32)
				resumen = reg + p + 2;
			p += 2 + tam[j];
		}
		if (p + 4 > n)
			return -EBADMSG;
		tam_ev = le32(reg + p);
		ev = reg + p + 4;
		if (tam_ev > n - p - 4)
			return -EBADMSG;
		p += 4 + tam_ev;
		if (ind != pcr || tipo == EV_NO_ACTION)
			continue;
		if (!resumen)
			return -EBADMSG;
		if (tipo == EV_EFI_VARIABLE_DRIVER_CONFIG) {
			const u8 *datos;
			size_t nd;
			u8 r[32];

			if (es_dbx(ev, tam_ev, &datos, &nd)) {
				if (dbx_medido)
					*dbx_medido = datos;
				if (ndbx_medido)
					*ndbx_medido = nd;
				/* El resumen medido tiene que ser el de estos datos:
				 * si no, no sabríamos rehacerlo con otros. */
				rc = resumen_dbx(datos, nd, r);
				if (rc)
					return rc;
				if (memcmp(r, resumen, 32))
					return -EBADMSG;
				if (dbx) {
					rc = resumen_dbx(dbx, ndbx, b + 32);
					if (rc)
						return rc;
					memcpy(b, valor, 32);
					sl_sha256(b, 64, valor);
					continue;
				}
			}
		}
		memcpy(b, valor, 32);
		memcpy(b + 32, resumen, 32);
		sl_sha256(b, 64, valor);
	}
	return 0;
}

void sl_politica_o(const u8 nombre_k[34], const u8 pcr7[32], const u8 pcr14[32],
		   u8 digest[32])
{
	u8 b[32 + 4 + 34], d[32];

	/* PolicyAuthorize(K): H(0…0 || CC || nombre de K), y luego H(· || policyRef). */
	memset(b, 0, 32);
	b[32] = 0x00; b[33] = 0x00; b[34] = 0x01; b[35] = 0x6A;
	memcpy(b + 36, nombre_k, 34);
	sl_sha256(b, sizeof(b), d);
	sl_sha256(d, 32, digest);

	/* PolicyPCR(SHA-256: 7, 14) con pcrDigest = H(PCR 7 || PCR 14). */
	{
		u8 v[64], c[32 + 4 + 10 + 32];

		memcpy(v, pcr7, 32);
		memcpy(v + 32, pcr14, 32);
		memcpy(c, digest, 32);
		c[32] = 0x00; c[33] = 0x00; c[34] = 0x01; c[35] = 0x7F;
		/* TPML_PCR_SELECTION: 1 selección, SHA-256, 3 bytes de mapa. */
		c[36] = 0; c[37] = 0; c[38] = 0; c[39] = 1;
		c[40] = 0x00; c[41] = 0x0B; c[42] = 3;
		c[43] = 1u << 7;		/* PCR 7 */
		c[44] = 1u << (14 - 8);		/* PCR 14 */
		c[45] = 0;
		sl_sha256(v, 64, c + 46);
		sl_sha256(c, sizeof(c), digest);
	}
}
