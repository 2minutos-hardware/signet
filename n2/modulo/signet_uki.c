// SPDX-License-Identifier: GPL-2.0
/* Autoaprobación de UKI. Véase signet_uki.h. */
#include "signet_uki.h"

#define MAX_SECCIONES	24

static u16 le16(const u8 *p)
{
	return (u16)(p[0] | p[1] << 8);
}

static u32 le32(const u8 *p)
{
	return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
}

/* Las secciones que mide systemd-stub en el PCR 11, en su orden. */
static const char *const medidas[] = {
	".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb",
	".uname", ".sbat", ".pcrpkey", ".dtbauto", ".hwids", ".efifw",
};

struct seccion {
	char nombre[9];
	u32 tam_virtual, tam_bruto, pos;
};

static void extender(u8 pcr[32], const u8 *datos, size_t n)
{
	u8 b[64];

	memcpy(b, pcr, 32);
	sl_sha256(datos, n, b + 32);
	sl_sha256(b, 64, pcr);
}

static int version_de(const u8 *d, size_t n, u32 *v)
{
	size_t i = 0;
	u32 r = 0;

	if (n < 9 || memcmp(d, "version=", 8))
		return -EINVAL;
	for (i = 8; i < n && d[i] >= '0' && d[i] <= '9' && r < 100000000; i++)
		r = r * 10 + (d[i] - '0');
	if (i == 8)
		return -EINVAL;
	*v = r;
	return 0;
}

int sl_uki_examinar(const u8 *pe, size_t n, struct sl_uki *u)
{
	struct seccion s[MAX_SECCIONES];
	int orden[MAX_SECCIONES], ns, i, j, hay_version = 0;
	size_t pe_off, opt, dirs, cab, sec, suma, cert_pos, cert_tam;
	void *h;

	memset(u, 0, sizeof(*u));
	if (n < 0x40 || pe[0] != 'M' || pe[1] != 'Z')
		return -EINVAL;
	pe_off = le32(pe + 0x3c);
	if (pe_off > n - 24 || memcmp(pe + pe_off, "PE\0\0", 4))
		return -EINVAL;
	ns = le16(pe + pe_off + 6);
	opt = pe_off + 24;
	if (ns < 1 || ns > MAX_SECCIONES || opt + 112 > n || le16(pe + opt) != 0x20b)
		return -EINVAL;				/* solo PE32+ */
	cab = le32(pe + opt + 60);			/* SizeOfHeaders */
	if (le32(pe + opt + 108) < 5)			/* NumberOfRvaAndSizes */
		return -EINVAL;
	dirs = opt + 112;
	sec = opt + le16(pe + pe_off + 20);		/* tras la cabecera opcional */
	/* Primero que las cabeceras (y la entrada de la tabla de certificados)
	 * están dentro del archivo; después, leerlas. */
	if (dirs + 5 * 8 > cab || cab > n || sec + 40 * (size_t)ns > cab)
		return -EINVAL;
	cert_pos = le32(pe + dirs + 4 * 8);
	cert_tam = le32(pe + dirs + 4 * 8 + 4);
	if (!cert_tam || cert_pos < cab || cert_pos > n || cert_tam > n - cert_pos)
		return -EINVAL;

	for (i = 0; i < ns; i++) {
		const u8 *p = pe + sec + 40 * i;

		memcpy(s[i].nombre, p, 8);
		s[i].nombre[8] = 0;
		s[i].tam_virtual = le32(p + 8);
		s[i].tam_bruto = le32(p + 16);
		s[i].pos = le32(p + 20);
		if (s[i].pos > n || s[i].tam_bruto > n - s[i].pos)
			return -EINVAL;
		orden[i] = i;
	}

	/*
	 * Hash Authenticode: la cabecera sin CheckSum ni la entrada de la tabla de
	 * certificados; las secciones por orden de posición en el archivo; y lo
	 * que quede detrás, sin la tabla de certificados.
	 */
	for (i = 1; i < ns; i++)
		for (j = i; j > 0 && s[orden[j]].pos < s[orden[j - 1]].pos; j--) {
			int t = orden[j];

			orden[j] = orden[j - 1];
			orden[j - 1] = t;
		}
	h = sl_sha256_crear();
	if (!h)
		return -ENOMEM;
	sl_sha256_mas(h, pe, opt + 64);
	sl_sha256_mas(h, pe + opt + 68, dirs + 4 * 8 - (opt + 68));
	sl_sha256_mas(h, pe + dirs + 5 * 8, cab - (dirs + 5 * 8));
	suma = cab;
	for (i = 0; i < ns; i++) {
		struct seccion *x = &s[orden[i]];

		if (!x->tam_bruto)
			continue;
		sl_sha256_mas(h, pe + x->pos, x->tam_bruto);
		suma += x->tam_bruto;
	}
	if (suma < cert_pos)
		sl_sha256_mas(h, pe + suma, cert_pos - suma);
	sl_sha256_acabar(h, u->authenticode);

	/* La firma: el primer WIN_CERTIFICATE, PKCS#7 SignedData. */
	/* dwLength: al menos su propia cabecera (8 bytes), o nfirma daría la
	 * vuelta (unos 4 GB) y se leería fuera de la UKI. */
	if (cert_tam < 8 || le32(pe + cert_pos) < 8 || le32(pe + cert_pos) > cert_tam ||
	    le16(pe + cert_pos + 4) != 0x0200 || le16(pe + cert_pos + 6) != 0x0002)
		return -EINVAL;
	u->firma = pe + cert_pos + 8;
	u->nfirma = le32(pe + cert_pos) - 8;

	/* PCR 11 en enter-initrd, como systemd-measure. */
	memset(u->pcr11, 0, 32);
	for (j = 0; j < (int)(sizeof(medidas) / sizeof(medidas[0])); j++) {
		for (i = 0; i < ns && strcmp(s[i].nombre, medidas[j]); i++)
			;
		if (i == ns)
			continue;
		/* systemd mide el tamaño virtual; si fuera mayor que lo que hay en el
		 * archivo, rellenaría con ceros: no se acepta. */
		if (s[i].tam_virtual > s[i].tam_bruto)
			return -EINVAL;
		extender(u->pcr11, (const u8 *)medidas[j], strlen(medidas[j]) + 1);
		extender(u->pcr11, pe + s[i].pos, s[i].tam_virtual);
	}
	extender(u->pcr11, (const u8 *)"enter-initrd", 12);

	for (i = 0; i < ns; i++) {
		if (!strcmp(s[i].nombre, ".profile"))
			return -EINVAL;		/* UKI con varios perfiles: no */
		if (!strcmp(s[i].nombre, ".signet")) {
			if (version_de(pe + s[i].pos, s[i].tam_virtual < s[i].tam_bruto ?
				       s[i].tam_virtual : s[i].tam_bruto, &u->version))
				return -EINVAL;
			hay_version = 1;
		}
	}
	return hay_version ? 0 : -EINVAL;
}

/* Lee un elemento DER: etiqueta, longitud (hasta 4 bytes) y valor. */
static int der(const u8 *p, size_t n, size_t *pos, u8 etiqueta,
	       const u8 **valor, size_t *len)
{
	size_t l, i = *pos;

	if (i + 2 > n || p[i] != etiqueta)
		return -EBADMSG;
	l = p[i + 1];
	i += 2;
	if (l & 0x80) {
		size_t k = l & 0x7f;

		if (k < 1 || k > 4 || i + k > n)
			return -EBADMSG;
		for (l = 0; k--; i++)
			l = l << 8 | p[i];
	}
	if (l > n - i)
		return -EBADMSG;
	*valor = p + i;
	*len = l;
	*pos = i + l;
	return 0;
}

int sl_uki_hash_firmado(const u8 *c, size_t n, const u8 **hash)
{
	static const u8 sha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
	const u8 *spc, *x, *di, *alg, *oid, *h;
	size_t nspc, nx, ndi, nalg, noid, nh, p = 0;

	/* SpcIndirectDataContent ::= SEQUENCE { data, messageDigest DigestInfo } */
	if (der(c, n, &p, 0x30, &spc, &nspc))
		return -EBADMSG;
	p = 0;
	if (der(spc, nspc, &p, 0x30, &x, &nx) ||		/* data */
	    der(spc, nspc, &p, 0x30, &di, &ndi))		/* DigestInfo */
		return -EBADMSG;
	p = 0;
	if (der(di, ndi, &p, 0x30, &alg, &nalg) || der(di, ndi, &p, 0x04, &h, &nh))
		return -EBADMSG;
	p = 0;
	if (der(alg, nalg, &p, 0x06, &oid, &noid) || noid != sizeof(sha256) ||
	    memcmp(oid, sha256, sizeof(sha256)) || nh != 32)
		return -EBADMSG;
	*hash = h;
	return 0;
}
