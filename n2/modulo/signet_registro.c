// SPDX-License-Identifier: GPL-2.0
/* Registro de eventos del firmware y PCR 7 previsto. Véase signet_registro.h. */
#include "signet_registro.h"

#define EV_NO_ACTION			0x00000003
#define EV_IPL				0x0000000d
#define EV_EFI_VARIABLE_DRIVER_CONFIG	0x80000001
#define ALG_SHA256			0x000B
#define MAX_ALGS			8

/* d719b2cb-3d3a-4596-a3bc-dad00e67656f (db, dbx) y 8be4df61-93ca-11d2-aa0d-
 * 00e098032b8c (variables globales: PK, KEK), con los tres primeros campos en
 * little-endian, como un EFI_GUID en memoria. */
static const u8 guid_db[16] = {
	0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45,
	0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
};
static const u8 guid_global[16] = {
	0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11,
	0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
};
const char *const sl_nombres_sb[SL_VARS_SB] = { "PK", "KEK", "db", "dbx" };
static const u8 *const guids_sb[SL_VARS_SB] = { guid_global, guid_global, guid_db, guid_db };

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

/* El nombre de la variable `i` en UTF-16LE, en `b`; devuelve los caracteres. */
static size_t nombre_utf16(int i, u8 *b)
{
	const char *c = sl_nombres_sb[i];
	size_t k;

	for (k = 0; c[k]; k++) {
		b[2 * k] = (u8)c[k];
		b[2 * k + 1] = 0;
	}
	return k;
}

/* ¿Es `ev` (UEFI_VARIABLE_DATA) una de las variables de Secure Boot? */
static int es_var_sb(const u8 *ev, size_t n, const u8 **datos, size_t *ndatos)
{
	u8 nombre[8];
	u64 nnombre, nd;
	int i;

	if (n < 32)
		return -1;
	nnombre = le64(ev + 16);
	nd = le64(ev + 24);
	for (i = 0; i < SL_VARS_SB; i++) {
		size_t k = nombre_utf16(i, nombre);

		if (!memcmp(ev, guids_sb[i], 16) && nnombre == k && n == 32 + 2 * k + nd &&
		    !memcmp(ev + 32, nombre, 2 * k)) {
			*datos = ev + 32 + 2 * k;
			*ndatos = (size_t)nd;
			return i;
		}
	}
	return -1;
}

/*
 * Resumen del evento de la variable `i` con unos datos: SHA-256 de todo el
 * UEFI_VARIABLE_DATA (GUID, longitudes, nombre y datos), como mide el firmware
 * las variables de configuración de Secure Boot.
 */
static int resumen_var(int i, const u8 *datos, size_t nd, u8 resumen[32])
{
	static u8 b[128 * 1024];	/* dbx de Microsoft: unos 30 KB */
	size_t k;

	if (nd > sizeof(b) - 40)
		return -E2BIG;
	memcpy(b, guids_sb[i], 16);
	k = nombre_utf16(i, b + 32);
	pon_le64(b + 16, k);
	pon_le64(b + 24, nd);
	memcpy(b + 32 + 2 * k, datos, nd);
	sl_sha256(b, 32 + 2 * k + nd, resumen);
	return 0;
}

/* Algoritmos del registro, de su primer evento («Spec ID Event03»). */
struct registro {
	const u8 *reg;
	size_t n, p;
	u32 nalgs;
	u16 alg[MAX_ALGS], tam[MAX_ALGS];
};

struct evento {
	u32 pcr, tipo, tam;
	const u8 *resumen;	/* SHA-256; NULL si el evento no lo trae */
	const u8 *datos;
};

static int abrir_registro(struct registro *r, const u8 *reg, size_t n)
{
	size_t tam_spec;
	u32 i;

	r->reg = reg;
	r->n = n;
	if (n < 32 + 4 + 16 + 8 + 4)
		return -EBADMSG;
	tam_spec = le32(reg + 28);
	if (le32(reg + 4) != EV_NO_ACTION || 32 + tam_spec > n || tam_spec < 28 ||
	    memcmp(reg + 32, "Spec ID Event03", 16))
		return -EBADMSG;
	r->nalgs = le32(reg + 32 + 24);
	if (r->nalgs == 0 || r->nalgs > MAX_ALGS || 28 + 4 * (size_t)r->nalgs > tam_spec)
		return -EBADMSG;
	for (i = 0; i < r->nalgs; i++) {
		r->alg[i] = le16(reg + 32 + 28 + 4 * i);
		r->tam[i] = le16(reg + 32 + 28 + 4 * i + 2);
	}
	r->p = 32 + tam_spec;
	return 0;
}

/* El siguiente TCG_PCR_EVENT2: 1 si hay, 0 al final, -EBADMSG. */
static int siguiente(struct registro *r, struct evento *e)
{
	const u8 *reg = r->reg;
	size_t n = r->n, p = r->p;
	u32 cuenta, i;

	if (p + 12 > n)
		return 0;
	e->pcr = le32(reg + p);
	e->tipo = le32(reg + p + 4);
	cuenta = le32(reg + p + 8);
	if (e->pcr == 0xffffffff || cuenta == 0)	/* relleno al final */
		return 0;
	if (cuenta > MAX_ALGS)
		return -EBADMSG;
	p += 12;
	e->resumen = NULL;
	for (i = 0; i < cuenta; i++) {
		u32 j;
		u16 a;

		if (p + 2 > n)
			return -EBADMSG;
		a = le16(reg + p);
		for (j = 0; j < r->nalgs && r->alg[j] != a; j++)
			;
		if (j == r->nalgs || p + 2 + r->tam[j] > n)
			return -EBADMSG;
		if (a == ALG_SHA256 && r->tam[j] == 32)
			e->resumen = reg + p + 2;
		p += 2 + r->tam[j];
	}
	if (p + 4 > n)
		return -EBADMSG;
	e->tam = le32(reg + p);
	e->datos = reg + p + 4;
	if (e->tam > n - p - 4)
		return -EBADMSG;
	r->p = p + 4 + e->tam;
	return 1;
}

int sl_registro_pcr(const u8 *reg, size_t n, unsigned int pcr,
		    const struct sl_var_sb *nuevas, u8 valor[32],
		    struct sl_var_sb *medidas)
{
	struct registro r;
	struct evento e;
	u8 b[64];
	int rc;

	memset(valor, 0, 32);
	if (medidas)
		memset(medidas, 0, SL_VARS_SB * sizeof(*medidas));
	rc = abrir_registro(&r, reg, n);
	if (rc)
		return rc;
	while ((rc = siguiente(&r, &e)) > 0) {
		if (e.pcr != pcr || e.tipo == EV_NO_ACTION)
			continue;
		if (!e.resumen)
			return -EBADMSG;
		if (e.tipo == EV_EFI_VARIABLE_DRIVER_CONFIG) {
			const u8 *datos;
			size_t nd;
			u8 h[32];
			int v = es_var_sb(e.datos, e.tam, &datos, &nd);

			if (v >= 0) {
				if (medidas) {
					medidas[v].datos = datos;
					medidas[v].n = nd;
				}
				/* El resumen medido tiene que ser el de estos datos:
				 * si no, no sabríamos rehacerlo con otros. */
				rc = resumen_var(v, datos, nd, h);
				if (rc)
					return rc;
				if (memcmp(h, e.resumen, 32))
					return -EBADMSG;
				if (nuevas && nuevas[v].datos) {
					rc = resumen_var(v, nuevas[v].datos, nuevas[v].n, b + 32);
					if (rc)
						return rc;
					memcpy(b, valor, 32);
					sl_sha256(b, 64, valor);
					continue;
				}
			}
		}
		memcpy(b, valor, 32);
		memcpy(b + 32, e.resumen, 32);
		sl_sha256(b, 64, valor);
	}
	return rc;
}

int sl_registro_ipl(const u8 *reg, size_t n, unsigned int pcr, const char *desc,
		    u8 resumen[32])
{
	struct registro r;
	struct evento e;
	size_t l = strlen(desc) + 1;
	int rc, hay = 0;

	rc = abrir_registro(&r, reg, n);
	if (rc)
		return rc;
	while ((rc = siguiente(&r, &e)) > 0) {
		if (e.pcr != pcr || e.tipo != EV_IPL || e.tam != l || memcmp(e.datos, desc, l))
			continue;
		if (hay++ || !e.resumen)
			return -EBADMSG;	/* repetido: ¿cuál vale? */
		memcpy(resumen, e.resumen, 32);
	}
	if (rc)
		return rc;
	return hay ? 0 : -ENOENT;
}

/* a5c059a1-94e4-4aa7-87b5-ab155c2bf072 y c1c41626-504c-4092-aca9-41f936934328 */
static const u8 guid_x509[16] = {
	0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a,
	0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
};
static const u8 guid_sha256[16] = {
	0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40,
	0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
};

int sl_mok_comprobar(const u8 *lista, size_t n, const u8 (*permitidos)[32], size_t np,
		     u8 ajeno[32])
{
	size_t p = 0, q, i;

	while (p < n) {
		u32 tam_lista, tam_cab, tam_firma;
		int x509;

		if (n - p < 28)
			return -EBADMSG;
		tam_lista = le32(lista + p + 16);
		tam_cab = le32(lista + p + 20);
		tam_firma = le32(lista + p + 24);
		if (tam_lista < 28 || tam_lista > n - p || tam_cab > tam_lista - 28 ||
		    tam_firma <= 16 || (tam_lista - 28 - tam_cab) % tam_firma)
			return -EBADMSG;
		x509 = !memcmp(lista + p, guid_x509, 16);
		/* Resúmenes de binarios EFI: no son claves y el kernel no los usa
		 * para módulos. Cualquier otro tipo (claves RSA...), no. */
		if (!x509 && (memcmp(lista + p, guid_sha256, 16) || tam_firma != 16 + 32)) {
			memset(ajeno, 0, 32);
			return -EPERM;
		}
		for (q = p + 28 + tam_cab; x509 && q < p + tam_lista; q += tam_firma) {
			u8 h[32];

			sl_sha256(lista + q + 16, tam_firma - 16, h);
			for (i = 0; i < np && memcmp(h, permitidos[i], 32); i++)
				;
			if (i == np) {
				memcpy(ajeno, h, 32);
				return -EPERM;
			}
		}
		p += tam_lista;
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
