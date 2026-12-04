// SPDX-License-Identifier: GPL-2.0
/*
 * Núcleo TPM de .signet N2. Véase signet_tpm.h.
 *
 * Referencias: TPM 2.0 Library Specification, Part 1 (sesiones: 19.6 HMAC,
 * 21 cifrado de parámetros, 11.4.10 KDFa/KDFe, C.6.1 sal ECC) y Part 3.
 */
#include "signet_tpm.h"
#include "signet_id.h"

/* -- Constantes TPM 2.0 --------------------------------------------------- */
#define ST_NO_SESIONES		0x8001
#define ST_SESIONES		0x8002

#define CC_NV_UNDEFINE		0x00000122
#define CC_NV_DEFINE		0x0000012A
#define CC_CREATE_PRIMARY	0x00000131
#define CC_NV_INCREMENT		0x00000134
#define CC_POLICY_NV		0x00000149
#define CC_NV_READ		0x0000014E
#define CC_NV_WRITE		0x00000137
#define CC_READ_CLOCK		0x00000181
#define CC_CREATE		0x00000153
#define CC_LOAD			0x00000157
#define CC_RSA_DECRYPT		0x00000159
#define CC_SIGN			0x0000015D
#define CC_UNSEAL		0x0000015E
#define CC_FLUSH		0x00000165
#define CC_NV_READ_PUBLIC	0x00000169
#define CC_GET_CAPABILITY	0x0000017A
#define CC_LOAD_EXTERNAL	0x00000167
#define CC_POLICY_AUTHORIZE	0x0000016A
#define CC_START_AUTH		0x00000176
#define CC_VERIFY_SIGNATURE	0x00000177
#define CC_PCR_READ		0x0000017E
#define CC_POLICY_PCR		0x0000017F
#define CC_PCR_EXTEND		0x00000182
#define CC_PCR_RESET		0x0000013D
#define CC_ACTIVATE_CRED	0x00000147
#define CC_CERTIFY		0x00000148
#define CC_CERTIFY_CREATION	0x0000014A
#define CC_POLICY_SECRET	0x00000151
#define CC_RSA_ENCRYPT		0x00000174
#define CC_POLICY_GET_DIGEST	0x00000189

#define RH_OWNER		0x40000001
#define RH_NULL			0x40000007
#define RH_ENDORSEMENT		0x4000000B
#define RS_PW			0x40000009

#define ALG_RSA			0x0001
#define ALG_AES			0x0006
#define ALG_KEYEDHASH		0x0008
#define ALG_SHA256		0x000B
#define ALG_NULL		0x0010
#define ALG_RSASSA		0x0014
#define ALG_OAEP		0x0017
#define ALG_ECC			0x0023
#define ALG_CFB			0x0043
#define ECC_NIST_P256		0x0003

#define SE_HMAC			0x00
#define SE_POLICY		0x01
#define SE_TRIAL		0x03

#define SA_CONTINUAR		0x01
#define SA_DESCIFRAR		0x20	/* el 1.er parámetro de la orden va cifrado */
#define SA_CIFRAR		0x40	/* el 1.er parámetro de la respuesta va cifrado */
#define SA_AUDITAR		0x80	/* sesión de auditoría: autentica la respuesta */
#define ST_ATTEST_CERTIFY	0x8017
#define ST_ATTEST_CREATION	0x801A
#define TPM_GENERATED		0xff544347

#define OBJ_FIXEDTPM		(1u << 1)
#define OBJ_FIXEDPARENT		(1u << 4)
#define OBJ_SENSITIVEDATAORIGIN	(1u << 5)
#define OBJ_USERWITHAUTH	(1u << 6)
#define OBJ_ADMINWITHPOLICY	(1u << 7)
#define OBJ_NODA		(1u << 10)
#define OBJ_RESTRICTED		(1u << 16)
#define OBJ_DECRYPT		(1u << 17)
#define OBJ_SIGN		(1u << 18)

#define ST_VERIFIED		0x8022
#define ST_HASHCHECK		0x8024

/* Contador de revocación: monótono aunque se borre y se vuelva a crear. */
#define NV_AUTHWRITE		(1u << 2)
#define NV_COUNTER		(1u << 4)
#define NV_OWNERREAD		(1u << 17)
#define NV_NO_DA		(1u << 25)
#define NV_WRITTEN		(1u << 29)
#define NV_ATRIBUTOS		(NV_COUNTER | NV_AUTHWRITE | NV_OWNERREAD | NV_NO_DA)
#define NV_AUTHREAD		(1u << 18)
#define NV_ATR_ESTADO		(NV_AUTHWRITE | NV_AUTHREAD | NV_NO_DA)
#define EO_UNSIGNED_LE		0x0009
#define TAM_TICKET		(2 + 4 + 2 + 64)

#define TAM_NONCE		32

/* -- Serialización ---------------------------------------------------------- */
struct esc {
	u8 *b;
	size_t n, cap;
	int mal;
};

static void e_bytes(struct esc *e, const void *p, size_t n)
{
	if (e->mal || n > e->cap - e->n) {
		e->mal = 1;
		return;
	}
	if (n)
		memcpy(e->b + e->n, p, n);
	e->n += n;
}

static void e8(struct esc *e, u8 v)
{
	e_bytes(e, &v, 1);
}

static void e16(struct esc *e, u16 v)
{
	u8 b[2] = { v >> 8, v & 0xff };

	e_bytes(e, b, 2);
}

static void e32(struct esc *e, u32 v)
{
	u8 b[4] = { v >> 24, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff };

	e_bytes(e, b, 4);
}

static void e2b(struct esc *e, const void *p, u16 n)
{
	e16(e, n);
	e_bytes(e, p, n);
}

struct lec {
	const u8 *b;
	size_t n, pos;
	int mal;
};

static const u8 *l_bytes(struct lec *l, size_t n)
{
	const u8 *p;

	if (l->mal || n > l->n - l->pos) {
		l->mal = 1;
		return NULL;
	}
	p = l->b + l->pos;
	l->pos += n;
	return p;
}

static u16 g16(const u8 *p)
{
	return (u16)(p[0] << 8 | p[1]);
}

static u32 g32(const u8 *p)
{
	return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3];
}

static void p32(u8 *p, u32 v)
{
	p[0] = v >> 24;
	p[1] = (v >> 16) & 0xff;
	p[2] = (v >> 8) & 0xff;
	p[3] = v & 0xff;
}

static u8 l8(struct lec *l)
{
	const u8 *p = l_bytes(l, 1);

	return p ? p[0] : 0;
}

static u16 l16(struct lec *l)
{
	const u8 *p = l_bytes(l, 2);

	return p ? g16(p) : 0;
}

static u32 l32(struct lec *l)
{
	const u8 *p = l_bytes(l, 4);

	return p ? g32(p) : 0;
}

static const u8 *l2b(struct lec *l, u16 *n)
{
	*n = l16(l);
	return l_bytes(l, *n);
}

static int distintos(const u8 *a, const u8 *b, size_t n)
{
	u8 d = 0;

	while (n--)
		d |= *a++ ^ *b++;
	return d != 0;
}

/* -- Derivación de claves --------------------------------------------------- */
static SL_NOINLINE void kdfa(const u8 *clave, size_t nclave, const char *etiqueta,
		 const u8 *u, size_t nu, const u8 *v, size_t nv,
		 u8 *salida, size_t nsal)
{
	u8 buf[4 + 16 + 2 * 40 + 4], h[32];	/* etiquetas y contextos (nombres) */
	size_t hecho = 0, ne = strlen(etiqueta) + 1;	/* con el 0 final */
	struct esc e;
	u32 i;

	for (i = 1; hecho < nsal; i++) {
		size_t m;

		e = (struct esc){ buf, 0, sizeof(buf), 0 };
		e32(&e, i);
		e_bytes(&e, etiqueta, ne);
		e_bytes(&e, u, nu);
		e_bytes(&e, v, nv);
		e32(&e, (u32)(nsal * 8));
		sl_hmac_sha256(clave, nclave, buf, e.n, h);
		m = nsal - hecho < 32 ? nsal - hecho : 32;
		memcpy(salida + hecho, h, m);
		hecho += m;
	}
	sl_borrar(h, sizeof(h));
}

/* KDFe para la sal ECC: un solo bloque de 256 bits. */
static SL_NOINLINE void kdfe(const u8 z[32], const char *uso, const u8 u[32],
		 const u8 v[32], u8 sal[32])
{
	u8 buf[4 + 32 + 16 + 32 + 32];		/* etiquetas de hasta 15 + 1 */
	struct esc e = { buf, 0, sizeof(buf), 0 };

	e32(&e, 1);
	e_bytes(&e, z, 32);
	e_bytes(&e, uso, strlen(uso) + 1);
	e_bytes(&e, u, 32);
	e_bytes(&e, v, 32);
	sl_sha256(buf, e.n, sal);
	sl_borrar(buf, sizeof(buf));
}

/* -- Sesiones --------------------------------------------------------------- */
struct sesion {
	u32 handle;
	int politica;
	u8 clave[32];
	u8 nclave;
	u8 nonce_tpm[TAM_NONCE];
	u16 nnonce_tpm;
	u8 nonce_yo[TAM_NONCE];
};

/* AES-128-CFB de bloque completo (CFB-128), en el sitio, como el TPM. */
static int aes128_cfb(const u8 clave[16], const u8 iv[16], u8 *buf, size_t n,
		      int cifrar)
{
	u8 fb[16], ks[16];
	size_t i, m;
	int rc = 0;

	memcpy(fb, iv, 16);
	while (n) {
		rc = sl_aes128_bloque(clave, fb, ks);
		if (rc)
			break;
		m = n < 16 ? n : 16;
		for (i = 0; i < m; i++) {
			u8 c = buf[i];

			buf[i] ^= ks[i];
			fb[i] = cifrar ? buf[i] : c;	/* la realimentación es el cifrado */
		}
		buf += m;
		n -= m;
	}
	sl_borrar(ks, sizeof(ks));
	sl_borrar(fb, sizeof(fb));
	return rc;
}

/* Cifra o descifra en el sitio el primer parámetro (un TPM2B) de `buf`. */
static int cifrar_param(u8 *buf, size_t n, const u8 *hclave, size_t nh,
			const u8 *nuevo, size_t nnuevo,
			const u8 *viejo, size_t nviejo, int cifrar)
{
	u8 km[32];
	u16 tam;
	int rc;

	if (n < 2)
		return -EPROTO;
	tam = g16(buf);
	if (tam > n - 2)
		return -EPROTO;
	kdfa(hclave, nh, "CFB", nuevo, nnuevo, viejo, nviejo, km, sizeof(km));
	rc = aes128_cfb(km, km + 16, buf + 2, tam, cifrar);
	sl_borrar(km, sizeof(km));
	return rc;
}

enum { AUTH_NINGUNA, AUTH_PW, AUTH_SESION };

struct orden {
	u32 cc;
	u32 handles[3];
	int nh;
	const u8 *nombres[3];	/* para cpHash (solo con AUTH_SESION) */
	u16 nnombres[3];
	const u8 *params;
	size_t nparams;
	int auth;
	struct sesion *ses;
	const u8 *valor;	/* authValue de la entidad autorizada */
	size_t nvalor;
	u8 atributos;
	/* Segunda sesión, para órdenes con dos autorizaciones (Certify,
	 * ActivateCredential): misma cpHash, su propia clave. */
	struct sesion *ses2;
	const u8 *valor2;
	size_t nvalor2;
	u8 atributos2;
	int nh_salida;
	/* salida */
	u32 h_salida;
	u8 *rparams;
	size_t nrparams;
};

static int ejecutar(struct sl_tpm *t, struct orden *o)
{
	struct esc e = { t->cmd, 0, sizeof(t->cmd), 0 };
	u16 etiqueta = o->auth == AUTH_NINGUNA ? ST_NO_SESIONES : ST_SESIONES;
	struct sesion *s = o->ses, *s2 = o->ses2;
	u8 hclave[64], hclave2[64], hmac[32], hmac2[32], resumen[32];
	size_t nhclave = 0, nhclave2 = 0, nrsp;
	u16 nhmac = 0, nhmac2 = 0;
	const u8 *params = o->params;
	struct lec l;
	u16 rtag;
	u32 rrc;
	int i, rc;

	if (o->nparams > sizeof(t->aux))
		return -E2BIG;

	e16(&e, etiqueta);
	e32(&e, 0);			/* tamaño, se rellena al final */
	e32(&e, o->cc);
	for (i = 0; i < o->nh; i++)
		e32(&e, o->handles[i]);

	if (o->auth == AUTH_PW) {
		e32(&e, 9);
		e32(&e, RS_PW);
		e16(&e, 0);
		e8(&e, 0);
		e16(&e, 0);
	} else if (o->auth == AUTH_SESION) {
		struct esc h;

		rc = sl_aleatorio(s->nonce_yo, TAM_NONCE);
		if (rc)
			return rc;
		memcpy(hclave, s->clave, s->nclave);
		nhclave = s->nclave;
		/*
		 * Sesión HMAC sin vincular: la clave es sessionKey || authValue.
		 * En una de política sin PolicyAuthValue, solo sessionKey.
		 */
		if (!s->politica && o->nvalor) {
			if (o->nvalor > 32)
				return -EINVAL;
			memcpy(hclave + nhclave, o->valor, o->nvalor);
			nhclave += o->nvalor;
		}
		/* Los parámetros se cifran en una copia antes del cpHash. */
		memcpy(t->aux, o->params, o->nparams);
		params = t->aux;
		if (o->atributos & SA_DESCIFRAR) {
			rc = cifrar_param(t->aux, o->nparams, hclave, nhclave,
					  s->nonce_yo, TAM_NONCE,
					  s->nonce_tpm, s->nnonce_tpm, 1);
			if (rc)
				goto fin;
		}
		/* cpHash = H(cc || nombres || parámetros), en t->rsp (aún libre). */
		h = (struct esc){ t->rsp, 0, sizeof(t->rsp), 0 };
		e32(&h, o->cc);
		for (i = 0; i < o->nh; i++)
			e_bytes(&h, o->nombres[i], o->nnombres[i]);
		e_bytes(&h, params, o->nparams);
		if (h.mal) {
			rc = -E2BIG;
			goto fin;
		}
		sl_sha256(t->rsp, h.n, resumen);
		if (nhclave) {
			h = (struct esc){ t->rsp, 0, sizeof(t->rsp), 0 };
			e_bytes(&h, resumen, 32);
			e_bytes(&h, s->nonce_yo, TAM_NONCE);
			e_bytes(&h, s->nonce_tpm, s->nnonce_tpm);
			e8(&h, o->atributos);
			sl_hmac_sha256(hclave, nhclave, t->rsp, h.n, hmac);
			nhmac = 32;
		}
		if (s2) {
			rc = sl_aleatorio(s2->nonce_yo, TAM_NONCE);
			if (rc)
				goto fin;
			memcpy(hclave2, s2->clave, s2->nclave);
			nhclave2 = s2->nclave;
			if (!s2->politica && o->nvalor2) {
				if (o->nvalor2 > 32) {
					rc = -EINVAL;
					goto fin;
				}
				memcpy(hclave2 + nhclave2, o->valor2, o->nvalor2);
				nhclave2 += o->nvalor2;
			}
			if (nhclave2) {
				h = (struct esc){ t->rsp, 0, sizeof(t->rsp), 0 };
				e_bytes(&h, resumen, 32);
				e_bytes(&h, s2->nonce_yo, TAM_NONCE);
				e_bytes(&h, s2->nonce_tpm, s2->nnonce_tpm);
				e8(&h, o->atributos2);
				sl_hmac_sha256(hclave2, nhclave2, t->rsp, h.n, hmac2);
				nhmac2 = 32;
			}
		}
		e32(&e, 4 + 2 + TAM_NONCE + 1 + 2 + nhmac +
			(s2 ? 4 + 2 + TAM_NONCE + 1 + 2 + nhmac2 : 0));
		e32(&e, s->handle);
		e2b(&e, s->nonce_yo, TAM_NONCE);
		e8(&e, o->atributos);
		e2b(&e, hmac, nhmac);
		if (s2) {
			e32(&e, s2->handle);
			e2b(&e, s2->nonce_yo, TAM_NONCE);
			e8(&e, o->atributos2);
			e2b(&e, hmac2, nhmac2);
		}
	}
	e_bytes(&e, params, o->nparams);
	if (e.mal) {
		rc = -E2BIG;
		goto fin;
	}
	p32(t->cmd + 2, (u32)e.n);

	rc = sl_transmitir(t->transporte, t->cmd, e.n, t->rsp, sizeof(t->rsp),
			   &nrsp);
	sl_borrar(t->aux, o->nparams);
	sl_borrar(t->cmd, e.n);
	if (rc)
		goto fin;
	if (nrsp < 10 || g32(t->rsp + 2) != nrsp) {
		rc = -EPROTO;
		goto fin;
	}
	rtag = g16(t->rsp);
	rrc = g32(t->rsp + 6);
	t->ultimo_rc = rrc;
	if (rrc) {
		rc = (int)rrc;
		goto fin;
	}

	l = (struct lec){ t->rsp, nrsp, 10, 0 };
	if (o->nh_salida)
		o->h_salida = l32(&l);
	if (rtag == ST_SESIONES) {
		u32 np = l32(&l);
		const u8 *nonce, *rhmac, *nonce2 = NULL, *rhmac2 = NULL;
		u16 nn, nrh, nn2 = 0, nrh2 = 0;
		u8 ratr, ratr2 = 0;

		o->rparams = (u8 *)l_bytes(&l, np);
		o->nrparams = np;
		nonce = l2b(&l, &nn);
		ratr = l8(&l);
		rhmac = l2b(&l, &nrh);
		if (o->auth == AUTH_SESION && s2) {
			nonce2 = l2b(&l, &nn2);
			ratr2 = l8(&l);
			rhmac2 = l2b(&l, &nrh2);
		}
		if (l.mal || nn > TAM_NONCE || nn2 > TAM_NONCE) {
			rc = -EPROTO;
			goto fin;
		}
		if (o->auth == AUTH_SESION && s2) {
			memcpy(s2->nonce_tpm, nonce2, nn2);
			s2->nnonce_tpm = nn2;
			if (nhclave2) {
				struct esc h = { t->aux, 0, sizeof(t->aux), 0 };

				e32(&h, 0);
				e32(&h, o->cc);
				e_bytes(&h, o->rparams, o->nrparams);
				sl_sha256(t->aux, h.n, resumen);
				h = (struct esc){ t->aux, 0, sizeof(t->aux), 0 };
				e_bytes(&h, resumen, 32);
				e_bytes(&h, s2->nonce_tpm, s2->nnonce_tpm);
				e_bytes(&h, s2->nonce_yo, TAM_NONCE);
				e8(&h, ratr2);
				sl_hmac_sha256(hclave2, nhclave2, t->aux, h.n, hmac2);
				if (nrh2 != 32 || distintos(hmac2, rhmac2, 32)) {
					rc = -EBADMSG;
					goto fin;
				}
			}
		}
		if (o->auth == AUTH_SESION) {
			memcpy(s->nonce_tpm, nonce, nn);
			s->nnonce_tpm = nn;
			if (nhclave) {
				struct esc h = { t->aux, 0, sizeof(t->aux), 0 };

				/* rpHash = H(rc || cc || parámetros de respuesta) */
				e32(&h, 0);
				e32(&h, o->cc);
				e_bytes(&h, o->rparams, o->nrparams);
				if (h.mal) {
					rc = -E2BIG;
					goto fin;
				}
				sl_sha256(t->aux, h.n, resumen);
				h = (struct esc){ t->aux, 0, sizeof(t->aux), 0 };
				e_bytes(&h, resumen, 32);
				e_bytes(&h, s->nonce_tpm, s->nnonce_tpm);
				e_bytes(&h, s->nonce_yo, TAM_NONCE);
				e8(&h, ratr);
				sl_hmac_sha256(hclave, nhclave, t->aux, h.n, hmac);
				if (nrh != 32 || distintos(hmac, rhmac, 32)) {
					rc = -EBADMSG;	/* respuesta manipulada */
					goto fin;
				}
			}
			if (o->atributos & SA_CIFRAR) {
				rc = cifrar_param(o->rparams, o->nrparams,
						  hclave, nhclave,
						  s->nonce_tpm, s->nnonce_tpm,
						  s->nonce_yo, TAM_NONCE, 0);
				if (rc)
					goto fin;
			}
		}
	} else {
		o->rparams = t->rsp + l.pos;
		o->nrparams = nrsp - l.pos;
	}
	rc = 0;
fin:
	sl_borrar(hclave, sizeof(hclave));
	sl_borrar(hclave2, sizeof(hclave2));
	return rc;
}

void sl_vaciar(struct sl_tpm *t, u32 handle)
{
	u8 p[4];
	struct orden o = { .cc = CC_FLUSH, .params = p, .nparams = 4 };

	if (!handle)
		return;
	p32(p, handle);
	ejecutar(t, &o);
}

static int cargar_ek(struct sl_tpm *t);

static SL_NOINLINE int iniciar_sesion(struct sl_tpm *t, u8 tipo, int con_sal,
				      struct sesion *s)
{
	u8 p[160], sal[32], pub[64], z[32];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_START_AUTH, .nh = 2, .nh_salida = 1 };
	struct lec l;
	const u8 *nonce;
	u16 nn;
	int rc;

	memset(s, 0, sizeof(*s));
	s->politica = tipo != SE_HMAC;
	rc = sl_aleatorio(s->nonce_yo, TAM_NONCE);
	if (rc)
		return rc;
	e2b(&e, s->nonce_yo, TAM_NONCE);
	if (con_sal) {
		/*
		 * Solo con una EK comprobada con su certificado (sl_primaria). Se
		 * carga para esta orden y se vacía enseguida.
		 */
		if (!t->ek_ok)
			return SL_E_CADENA;
		rc = cargar_ek(t);
		if (rc)
			return rc;
		rc = sl_ecdh_p256(t->ek_xy, pub, z);
		if (rc) {
			sl_vaciar(t, t->ek);
			t->ek = 0;
			return rc;
		}
		/* sal = KDFe(Z, "SECRET", Qe.x, Qtpm.x) */
		kdfe(z, "SECRET", pub, t->ek_xy, sal);
		e16(&e, 2 + 32 + 2 + 32);
		e2b(&e, pub, 32);
		e2b(&e, pub + 32, 32);
	} else {
		e16(&e, 0);
	}
	e8(&e, tipo);
	if (tipo == SE_TRIAL) {
		e16(&e, ALG_NULL);
	} else {
		e16(&e, ALG_AES);
		e16(&e, 128);
		e16(&e, ALG_CFB);
	}
	e16(&e, ALG_SHA256);

	o.handles[0] = con_sal ? t->ek : RH_NULL;
	o.handles[1] = RH_NULL;
	o.params = p;
	o.nparams = e.n;
	rc = ejecutar(t, &o);
	if (con_sal) {
		sl_vaciar(t, t->ek);
		t->ek = 0;
	}
	if (rc)
		goto fin;
	s->handle = o.h_salida;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	nonce = l2b(&l, &nn);
	if (l.mal || nn > TAM_NONCE) {
		sl_vaciar(t, s->handle);
		rc = -EPROTO;
		goto fin;
	}
	memcpy(s->nonce_tpm, nonce, nn);
	s->nnonce_tpm = nn;
	if (con_sal) {
		/* sessionKey = KDFa(sal, "ATH", nonceTPM, nonceCaller) */
		kdfa(sal, 32, "ATH", s->nonce_tpm, nn, s->nonce_yo, TAM_NONCE,
		     s->clave, 32);
		s->nclave = 32;
	}
fin:
	sl_borrar(sal, sizeof(sal));
	sl_borrar(z, sizeof(z));
	return rc;
}

static void e_pcrs(struct esc *e, const struct sl_pcrs *pcrs)
{
	e32(e, 1);
	e16(e, ALG_SHA256);
	e8(e, 3);
	e_bytes(e, pcrs->mapa, 3);
}

static int politica_pcr(struct sl_tpm *t, u32 sesion, const struct sl_pcrs *pcrs)
{
	u8 p[32];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_POLICY_PCR, .nh = 1 };

	e16(&e, 0);			/* pcrDigest vacío: el TPM usa los actuales */
	e_pcrs(&e, pcrs);
	o.handles[0] = sesion;
	o.params = p;
	o.nparams = e.n;
	return ejecutar(t, &o);
}

/* -- Primaria y objetos -------------------------------------------------- */
static int parse_publica_ecc(const u8 *pa, size_t n, u8 xy[64])
{
	struct lec l = { pa, n, 0, 0 };
	const u8 *x, *y;
	u16 nx, ny;

	if (l16(&l) != ALG_ECC)
		return -EPROTO;
	l16(&l);			/* nameAlg */
	l32(&l);			/* atributos */
	l2b(&l, &nx);			/* authPolicy */
	if (l16(&l) != ALG_NULL) {	/* simétrico */
		l16(&l);
		l16(&l);
	}
	if (l16(&l) != ALG_NULL)	/* esquema */
		l16(&l);
	if (l16(&l) != ECC_NIST_P256)
		return -EPROTO;
	if (l16(&l) != ALG_NULL)	/* kdf */
		l16(&l);
	x = l2b(&l, &nx);
	y = l2b(&l, &ny);
	if (l.mal || nx > 32 || ny > 32)
		return -EPROTO;
	memset(xy, 0, 64);
	memcpy(xy + 32 - nx, x, nx);
	memcpy(xy + 64 - ny, y, ny);
	return 0;
}

static void nombre_de(const u8 *pa, size_t n, u8 nombre[34])
{
	nombre[0] = ALG_SHA256 >> 8;
	nombre[1] = ALG_SHA256 & 0xff;
	sl_sha256(pa, n, nombre + 2);
}

/*
 * EK ECC P-256, plantilla L-2 del perfil de credenciales de EK del TCG:
 * fixedTPM, fixedParent, sensitiveDataOrigin, adminWithPolicy,
 * restricted, decrypt; authPolicy = PolicySecret(endorsement); unique de
 * 32 + 32 bytes a cero. Es la que certifica el índice 0x01C0000A.
 */
static const u8 plantilla_ek[] = {
	0x00, 0x23, 0x00, 0x0b,
	0x00, 0x03, 0x00, 0xb2,
	0x00, 0x20,
	0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8,
	0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
	0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64,
	0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
	0x00, 0x06, 0x00, 0x80, 0x00, 0x43,
	0x00, 0x10, 0x00, 0x03, 0x00, 0x10,
	0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};

/* Crea una primaria ECC P-256 en `jerarquia` con la plantilla `pl`. */
static int crear_primaria(struct sl_tpm *t, u32 jerarquia, const u8 *pl, size_t npl,
			  u32 *handle, u8 xy[64], u8 nombre[34])
{
	u8 p[160];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_CREATE_PRIMARY, .nh = 1, .auth = AUTH_PW,
			   .nh_salida = 1 };
	struct lec l;
	const u8 *pa;
	u16 npa;
	int rc;

	e16(&e, 4);			/* inSensitive: sin authValue ni datos */
	e16(&e, 0);
	e16(&e, 0);
	e2b(&e, pl, (u16)npl);
	e16(&e, 0);			/* outsideInfo */
	e32(&e, 0);			/* creationPCR */

	o.handles[0] = jerarquia;
	o.params = p;
	o.nparams = e.n;
	rc = ejecutar(t, &o);
	if (rc)
		return rc;
	*handle = o.h_salida;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	pa = l2b(&l, &npa);
	if (l.mal) {
		rc = -EPROTO;
	} else {
		rc = parse_publica_ecc(pa, npa, xy);
		if (nombre)
			nombre_de(pa, npa, nombre);
	}
	if (rc) {
		sl_vaciar(t, *handle);
		*handle = 0;
	}
	return rc;
}

/* Lee un índice NV entero (con su propia autorización, vacía). */
static int nv_leer_todo(struct sl_tpm *t, u32 indice, u8 *buf, size_t cap,
			size_t *n)
{
	u8 p[8];
	struct esc e;
	struct orden o = { .cc = CC_NV_READ_PUBLIC, .nh = 1 };
	struct lec l;
	const u8 *d;
	u16 tam, nd, trozo;
	int rc;

	o.handles[0] = indice;
	rc = ejecutar(t, &o);
	if (rc)
		return rc;
	/* TPM2B_NV_PUBLIC: tamaño, índice, nameAlg, atributos, authPolicy, dataSize */
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	l16(&l);
	l32(&l);
	l16(&l);
	l32(&l);
	l2b(&l, &nd);
	tam = l16(&l);
	if (l.mal || tam > cap)
		return -EPROTO;
	for (*n = 0; *n < tam; *n += nd) {
		trozo = tam - *n > 512 ? 512 : tam - *n;
		e = (struct esc){ p, 0, sizeof(p), 0 };
		e16(&e, trozo);
		e16(&e, (u16)*n);
		o = (struct orden){ .cc = CC_NV_READ, .nh = 2, .auth = AUTH_PW };
		o.handles[0] = indice;
		o.handles[1] = indice;
		o.params = p;
		o.nparams = e.n;
		rc = ejecutar(t, &o);
		if (rc)
			return rc;
		l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
		d = l2b(&l, &nd);
		if (l.mal || !nd || nd > trozo)
			return -EPROTO;
		memcpy(buf + *n, d, nd);
	}
	return 0;
}

/*
 * Índices NV de la cadena que existen (GetCapability de handles), para no
 * pedir los que no hay: el kernel registra cada respuesta de error.
 */
static int nv_cadena(struct sl_tpm *t, u32 indices[SL_MAX_CADENA])
{
	u8 p[12];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_GET_CAPABILITY };
	struct lec l;
	u32 i, n, h;
	int total = 0;

	e32(&e, 1);			/* TPM_CAP_HANDLES */
	e32(&e, SL_NV_CADENA);
	e32(&e, SL_MAX_CADENA);
	o.params = p;
	o.nparams = e.n;
	if (ejecutar(t, &o))
		return 0;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	l8(&l);				/* moreData */
	if (l32(&l) != 1)		/* capability */
		return 0;
	n = l32(&l);
	for (i = 0; i < n && !l.mal && total < SL_MAX_CADENA; i++) {
		h = l32(&l);
		if (!l.mal && h >= SL_NV_CADENA && h < SL_NV_CADENA + SL_MAX_CADENA)
			indices[total++] = h;
	}
	return total;
}

/*
 * Comprueba la EK recién creada. La primera vez, con su certificado: tiene que
 * llevar a una raíz de confianza y ser de esta misma clave. Las demás, que el
 * TPM da la misma EK que ya se comprobó.
 */
static int comprobar_ek(struct sl_tpm *t, const u8 xy[64])
{
	struct sl_der ek, cadena[SL_MAX_CADENA];
	u32 indices[SL_MAX_CADENA];
	u8 xy_cert[64];
	size_t usado = 0, n;
	int i, j, nindices, rc;

	if (t->ek_ok)
		return distintos(xy, t->ek_xy, 64) ? SL_E_EK_DISTINTA : 0;
	if (nv_leer_todo(t, SL_NV_EK_CERT, t->certs, sizeof(t->certs), &n))
		return SL_E_SIN_CERT;
	ek = (struct sl_der){ t->certs, n };
	usado = n;
	nindices = nv_cadena(t, indices);
	for (i = 0; i < t->nintermedios && i < SL_MAX_CADENA; i++)
		cadena[i] = t->intermedios[i];
	for (j = 0; j < nindices && i < SL_MAX_CADENA; j++) {
		if (nv_leer_todo(t, indices[j], t->certs + usado,
				 sizeof(t->certs) - usado, &n))
			continue;
		cadena[i++] = (struct sl_der){ t->certs + usado, n };
		usado += n;
	}
	rc = sl_verificar_ek(&ek, cadena, i, xy_cert);
	if (rc)
		return SL_E_CADENA;
	if (distintos(xy, xy_cert, 64))
		return SL_E_EK_DISTINTA;
	memcpy(t->ek_xy, xy_cert, 64);
	t->ek_ok = 1;
	return 0;
}

/* Carga la EK en t->ek y la comprueba (véase comprobar_ek). */
static int cargar_ek(struct sl_tpm *t)
{
	u8 xy[64];
	int rc;

	rc = crear_primaria(t, RH_ENDORSEMENT, plantilla_ek, sizeof(plantilla_ek),
			    &t->ek, xy, NULL);
	if (!rc)
		rc = comprobar_ek(t, xy);
	if (rc) {
		sl_vaciar(t, t->ek);
		t->ek = 0;
	}
	return rc;
}

const char *sl_explicar(int rc)
{
	switch (rc) {
	case SL_E_SIN_CERT:
		return "el TPM no tiene certificado de su EK: no se puede comprobar que sea auténtico";
	case SL_E_CADENA:
		return "el certificado de la EK no es de un fabricante de TPM de confianza";
	case SL_E_EK_DISTINTA:
		return "la EK que da el TPM no es la de su certificado (¿hay algo interpuesto en el bus?)";
	case -EBADMSG:
		return "la respuesta del TPM no es auténtica: su HMAC no cuadra (¿hay algo interpuesto en el bus?)";
	case SL_E_ATEST_RETO:
		return "atestación rechazada: no responde a este reto (¿repetida?)";
	case SL_E_ATEST_CLAVES:
		return "atestación rechazada: sus claves no son como las que crea el módulo";
	case SL_E_ATEST_OBJETO:
		return "atestación rechazada: lo certificado no es la clave que presenta";
	case SL_E_ATEST_CREACION:
		return "atestación rechazada: sus claves no se crearon en un arranque aprobado";
	case SL_E_ATEST_DATOS:
		return "atestación rechazada: no se hizo para este reto, este nivel o este destinatario";
	case SL_E_ATEST_FIRMA:
		return "atestación rechazada: la firma no es de su clave K";
	case SL_E_ESTADO:
		return "el estado de propiedad del dispositivo no está o no es auténtico (¿borrado?)";
	case SL_E_LLENO:
		return "la tabla está llena";
	case SL_E_LIBERADA:
		return "esa copia (o compra) ya se liberó en este dispositivo: no se abre más";
	case SL_E_RECIBO:
		return "el recibo no vale (no es de ese dispositivo o no es de esa copia)";
	case SL_E_COPIAS:
		return "hay copias fuera: hacen falta sus recibos";
	case SL_E_CADUCADO:
		return "el préstamo ha caducado: hay que devolverlo";
	case SL_E_PRESTADA:
		return "una compra prestada no se copia ni se transfiere";
	case SL_E_PIN:
		return "PIN equivocado";
	case SL_E_BLOQUEO:
		return "demasiados PIN equivocados: hay que esperar";
	case SL_E_LISTA_VIEJA:
		return "esa lista de revocaciones es más vieja que la que ya ha visto este dispositivo";
	case SL_E_SIN_LISTA:
		return "hace falta cargar la lista de revocaciones de la tienda (viene con las compras)";
	case SL_E_REVOCADO:
		return "este dispositivo está revocado por la tienda (perdido o robado)";
	case SL_E_OTRO_REVOCADO:
		return "el otro dispositivo está revocado por la tienda (perdido o robado)";
	case SL_E_LISTA:
		return "la lista de revocaciones no es de la tienda o está mal formada";
	}
	return NULL;
}

int sl_primaria(struct sl_tpm *t)
{
	/* Plantilla tipo SRK: ECC P-256, AES-128-CFB, restringida, de descifrado. */
	static const u8 srk[] = {
		0x00, 0x23, 0x00, 0x0b,			/* ECC, SHA-256 */
		0x00, 0x03, 0x04, 0x72,			/* atributos */
		0x00, 0x00,				/* authPolicy vacía */
		0x00, 0x06, 0x00, 0x80, 0x00, 0x43,	/* AES-128-CFB */
		0x00, 0x10, 0x00, 0x03, 0x00, 0x10,	/* sin esquema, P-256, sin KDF */
		0x00, 0x00, 0x00, 0x00,			/* unique vacío */
	};
	u8 xy[64];
	int rc;

	/* La EK ocupa un hueco de objetos: solo se carga para abrir sesiones. */
	rc = cargar_ek(t);
	sl_vaciar(t, t->ek);
	t->ek = 0;
	if (!rc)
		rc = crear_primaria(t, RH_OWNER, srk, sizeof(srk), &t->primaria, xy,
				    t->nombre_primaria);
	if (rc)
		sl_soltar(t);
	return rc;
}

void sl_soltar(struct sl_tpm *t)
{
	sl_vaciar(t, t->primaria);
	sl_vaciar(t, t->ek);
	t->primaria = 0;
	t->ek = 0;
}

static int blob_valido(const struct sl_blob *b)
{
	return b->n >= 2 && b->n <= SL_MAX_BLOB && g16(b->datos) == b->n - 2;
}

static int cargar(struct sl_tpm *t, const struct sl_blob *pub,
		  const struct sl_blob *priv, u32 *handle, u8 nombre[34])
{
	/* Con AUTH_PW `ejecutar` no copia los parámetros: se montan en t->aux. */
	struct esc e = { t->aux, 0, sizeof(t->aux), 0 };
	struct orden o = { .cc = CC_LOAD, .nh = 1, .auth = AUTH_PW,
			   .nh_salida = 1 };
	int rc;

	if (!blob_valido(pub) || !blob_valido(priv))
		return -EINVAL;
	e_bytes(&e, priv->datos, priv->n);
	e_bytes(&e, pub->datos, pub->n);
	if (e.mal)
		return -E2BIG;
	o.handles[0] = t->primaria;
	o.params = t->aux;
	o.nparams = e.n;
	rc = ejecutar(t, &o);
	if (rc)
		return rc;
	*handle = o.h_salida;
	nombre_de(pub->datos + 2, pub->n - 2, nombre);
	return 0;
}

static int copiar_2b(struct lec *l, struct sl_blob *b)
{
	size_t ini = l->pos;
	u16 n;

	l2b(l, &n);
	if (l->mal || n + 2u > SL_MAX_BLOB)
		return -EPROTO;
	memcpy(b->datos, l->b + ini, n + 2u);
	b->n = n + 2;
	return 0;
}

/* TPM2_Create bajo la primaria; inSensitive viaja cifrado. */
/*
 * Con `crea_pcrs`, el TPM apunta en los datos de creación el estado de esos
 * PCR y da un ticket con el que luego certifica que la clave se creó así
 * (CertifyCreation): es lo que prueba que una clave es de Signet (SPEC 13.2).
 */
static int crear(struct sl_tpm *t, struct sesion *s, int ultima,
		 const u8 *plantilla, size_t nplantilla,
		 const u8 *auth, u16 nauth, const u8 *datos, u16 ndatos,
		 const struct sl_pcrs *crea_pcrs, struct sl_blob *pub,
		 struct sl_blob *priv, struct sl_blob *crea, struct sl_blob *ticket)
{
	u8 p[512];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_CREATE, .nh = 1, .auth = AUTH_SESION };
	struct lec l;
	int rc;

	e16(&e, 2 + nauth + 2 + ndatos);
	e2b(&e, auth, nauth);
	e2b(&e, datos, ndatos);
	e2b(&e, plantilla, (u16)nplantilla);
	e16(&e, 0);
	if (crea_pcrs)
		e_pcrs(&e, crea_pcrs);
	else
		e32(&e, 0);
	if (e.mal) {
		rc = -E2BIG;
		goto fin;
	}
	o.handles[0] = t->primaria;
	o.nombres[0] = t->nombre_primaria;
	o.nnombres[0] = 34;
	o.params = p;
	o.nparams = e.n;
	o.ses = s;
	o.atributos = SA_DESCIFRAR | (ultima ? 0 : SA_CONTINUAR);
	rc = ejecutar(t, &o);
	if (rc)
		goto fin;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	rc = copiar_2b(&l, priv);
	if (!rc)
		rc = copiar_2b(&l, pub);
	if (!rc && crea && ticket) {
		size_t ini;
		u16 n;

		rc = copiar_2b(&l, crea);		/* TPM2B_CREATION_DATA */
		l2b(&l, &n);				/* creationHash */
		ini = l.pos;				/* TPMT_TK_CREATION */
		l16(&l);
		l32(&l);
		l2b(&l, &n);
		if (!rc && (l.mal || l.pos - ini > SL_MAX_BLOB))
			rc = -EPROTO;
		if (!rc) {
			memcpy(ticket->datos, l.b + ini, l.pos - ini);
			ticket->n = (u16)(l.pos - ini);
		}
	}
fin:
	sl_borrar(p, sizeof(p));
	return rc;
}

/*
 * Clave pública de la autoridad (la distribución), cargada sin parte privada
 * en la jerarquía owner. Solo sirve para comprobar sus firmas.
 */
static int cargar_autoridad(struct sl_tpm *t, const struct sl_autoridad *a,
			    u32 *handle, u8 nombre[34])
{
	u8 pl[320], p[340];
	struct esc ep = { pl, 0, sizeof(pl), 0 };
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_LOAD_EXTERNAL, .nh_salida = 1 };
	int rc;

	e16(&ep, ALG_RSA);
	e16(&ep, ALG_SHA256);
	e32(&ep, OBJ_USERWITHAUTH | OBJ_SIGN);
	e16(&ep, 0);
	e16(&ep, ALG_NULL);
	e16(&ep, ALG_RSASSA);
	e16(&ep, ALG_SHA256);
	e16(&ep, 2048);
	e32(&ep, 0);
	e2b(&ep, a->modulo, 256);

	e16(&e, 0);			/* sin parte privada */
	e2b(&e, pl, (u16)ep.n);
	e32(&e, RH_OWNER);
	if (ep.mal || e.mal)
		return -E2BIG;
	o.params = p;
	o.nparams = e.n;
	rc = ejecutar(t, &o);
	if (rc)
		return rc;
	*handle = o.h_salida;
	nombre_de(pl, ep.n, nombre);
	return 0;
}

/*
 * VerifySignature RSASSA-SHA256. Devuelve el ticket que exige PolicyAuthorize;
 * los tickets solo valen si la clave es de la jerarquía owner, no de la NULL.
 */
static int verificar(struct sl_tpm *t, u32 clave, const u8 resumen[32],
		     const u8 firma[256], u8 *ticket, size_t *nticket)
{
	u8 p[300];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_VERIFY_SIGNATURE, .nh = 1 };
	int rc;

	e2b(&e, resumen, 32);
	e16(&e, ALG_RSASSA);
	e16(&e, ALG_SHA256);
	e2b(&e, firma, 256);
	o.handles[0] = clave;
	o.params = p;
	o.nparams = e.n;
	rc = ejecutar(t, &o);
	if (rc)
		return rc;
	if (o.nrparams > TAM_TICKET || o.nrparams < 8)
		return -EPROTO;
	if (ticket) {
		memcpy(ticket, o.rparams, o.nrparams);
		*nticket = o.nrparams;
	}
	return 0;
}

/* PolicyAuthorize sin policyRef: lo firmado es H(política aprobada). */
static int politica_autorizar(struct sl_tpm *t, u32 sesion, const u8 *aprobada,
			      u16 naprobada, const u8 nombre[34],
			      const u8 *ticket, size_t nticket)
{
	u8 p[200];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_POLICY_AUTHORIZE, .nh = 1 };

	e2b(&e, aprobada, naprobada);
	e16(&e, 0);			/* policyRef */
	e2b(&e, nombre, 34);
	e_bytes(&e, ticket, nticket);
	if (e.mal)
		return -E2BIG;
	o.handles[0] = sesion;
	o.params = p;
	o.nparams = e.n;
	return ejecutar(t, &o);
}

/* -- Contador de revocación en NV ---------------------------------------------- */
static const u8 nombre_owner[4] = { 0x40, 0x00, 0x00, 0x01 };

static void e64(struct esc *e, u64 v)
{
	e32(e, (u32)(v >> 32));
	e32(e, (u32)v);
}

/* Nombre del índice: depende de si ya se ha escrito (TPMA_NV_WRITTEN). */
static void nombre_nv(int escrito, u8 nombre[34])
{
	u8 b[32];
	struct esc e = { b, 0, sizeof(b), 0 };

	e32(&e, SL_NV_INDICE);
	e16(&e, ALG_SHA256);
	e32(&e, NV_ATRIBUTOS | (escrito ? NV_WRITTEN : 0));
	e16(&e, 0);			/* authPolicy */
	e16(&e, 8);			/* dataSize */
	nombre_de(b, e.n, nombre);
}

static int nv_borrar(struct sl_tpm *t)
{
	struct orden o = { .cc = CC_NV_UNDEFINE, .nh = 2, .auth = AUTH_PW };

	o.handles[0] = RH_OWNER;
	o.handles[1] = SL_NV_INDICE;
	return ejecutar(t, &o);
}

/* Define el contador con authValue = S (solo el módulo puede incrementarlo).
 * S viaja cifrado: es el primer parámetro y la sesión lleva SA_DESCIFRAR. */
static int nv_definir(struct sl_tpm *t, struct sesion *s, const u8 secreto[32])
{
	u8 p[64];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_NV_DEFINE, .nh = 1, .auth = AUTH_SESION,
			   .atributos = SA_DESCIFRAR | SA_CONTINUAR };
	int rc;

	e2b(&e, secreto, SL_TAM_SECRETO);
	e16(&e, 4 + 2 + 4 + 2 + 2);
	e32(&e, SL_NV_INDICE);
	e16(&e, ALG_SHA256);
	e32(&e, NV_ATRIBUTOS);
	e16(&e, 0);
	e16(&e, 8);
	o.handles[0] = RH_OWNER;
	o.nombres[0] = nombre_owner;
	o.nnombres[0] = 4;
	o.params = p;
	o.nparams = e.n;
	o.ses = s;
	rc = ejecutar(t, &o);
	sl_borrar(p, sizeof(p));
	return rc;
}

static int nv_incrementar(struct sl_tpm *t, struct sesion *s,
			  const u8 secreto[32], int escrito)
{
	u8 nombre[34];
	struct orden o = { .cc = CC_NV_INCREMENT, .nh = 2, .auth = AUTH_SESION,
			   .atributos = SA_CONTINUAR };

	nombre_nv(escrito, nombre);
	o.handles[0] = SL_NV_INDICE;
	o.handles[1] = SL_NV_INDICE;
	o.nombres[0] = nombre;
	o.nombres[1] = nombre;
	o.nnombres[0] = 34;
	o.nnombres[1] = 34;
	o.ses = s;
	o.valor = secreto;
	o.nvalor = SL_TAM_SECRETO;
	return ejecutar(t, &o);
}

/*
 * Una sesión HMAC con sal para la EK comprobada, solo para autenticar una
 * respuesta: quien esté en el bus no conoce la clave de sesión y no puede
 * falsificar el HMAC. Si la EK aún no se ha comprobado, se comprueba.
 */
static int sesion_para_leer(struct sl_tpm *t, struct sesion *s)
{
	int rc;

	if (!t->ek_ok) {
		rc = cargar_ek(t);
		sl_vaciar(t, t->ek);
		t->ek = 0;
		if (rc)
			return rc;
	}
	return iniciar_sesion(t, SE_HMAC, 1, s);
}

/* Lee el contador con autorización owner por una sesión con sal: la
 * respuesta va autenticada (un valor falso haría saltarse una revocación). */
int sl_contador(struct sl_tpm *t, u64 *valor)
{
	u8 p[4];
	struct esc e = { p, 0, sizeof(p), 0 };
	static const u8 nombre_owner[4] = { 0x40, 0x00, 0x00, 0x01 };
	struct orden o = { .cc = CC_NV_READ, .nh = 2, .auth = AUTH_SESION };
	struct sesion ses;
	u8 nombre[34];
	struct lec l;
	const u8 *d;
	u16 nd;
	int rc;

	rc = sesion_para_leer(t, &ses);
	if (rc)
		return rc;
	e16(&e, 8);
	e16(&e, 0);
	nombre_nv(1, nombre);
	o.handles[0] = RH_OWNER;
	o.handles[1] = SL_NV_INDICE;
	o.nombres[0] = nombre_owner;
	o.nnombres[0] = 4;
	o.nombres[1] = nombre;
	o.nnombres[1] = 34;
	o.params = p;
	o.nparams = e.n;
	o.ses = &ses;
	rc = ejecutar(t, &o);
	if (rc) {
		sl_vaciar(t, ses.handle);
		return rc;
	}
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	d = l2b(&l, &nd);
	if (l.mal || nd != 8)
		return -EPROTO;
	*valor = (u64)g32(d) << 32 | g32(d + 4);
	return 0;
}

/* PolicyNV: el contador (8 bytes, big-endian) tiene que ser <= umbral. */
static int politica_nv(struct sl_tpm *t, u32 sesion, u64 umbral)
{
	u8 p[32];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_POLICY_NV, .nh = 3, .auth = AUTH_PW };

	e16(&e, 8);
	e64(&e, umbral);
	e16(&e, 0);			/* offset */
	e16(&e, EO_UNSIGNED_LE);
	o.handles[0] = RH_OWNER;	/* autoriza leer el índice (OWNERREAD) */
	o.handles[1] = SL_NV_INDICE;
	o.handles[2] = sesion;
	o.params = p;
	o.nparams = e.n;
	return ejecutar(t, &o);
}

/*
 * Política de una aprobación local, calculada en software (determinista; la
 * misma cuenta que hace el TPM en la sesión de política):
 *   PolicyPCR(fase = pcr)  y  PolicyNV(contador <= umbral)
 */
void sl_politica_local(const struct sl_pcrs *fase, const u8 pcr[32], u64 umbral,
		       u8 digest[32])
{
	u8 b[160], h[32], args[32], nombre[34];
	struct esc e = { b, 0, sizeof(b), 0 };

	sl_sha256(pcr, 32, h);			/* pcrDigest = H(valor del PCR) */
	memset(b, 0, 32);
	e.n = 32;
	e32(&e, CC_POLICY_PCR);
	e_pcrs(&e, fase);
	e_bytes(&e, h, 32);
	sl_sha256(b, e.n, digest);

	e = (struct esc){ b, 0, sizeof(b), 0 };
	e64(&e, umbral);
	e16(&e, 0);
	e16(&e, EO_UNSIGNED_LE);
	sl_sha256(b, e.n, args);
	nombre_nv(1, nombre);
	e = (struct esc){ b, 0, sizeof(b), 0 };
	e_bytes(&e, digest, 32);
	e32(&e, CC_POLICY_NV);
	e_bytes(&e, args, 32);
	e_bytes(&e, nombre, 34);
	sl_sha256(b, e.n, digest);
}

/* TPM2_Sign RSASSA-SHA256 con K (autorizada con S, por HMAC). */
static int firmar_k(struct sl_tpm *t, u32 k, const u8 nombre_k[34],
		    const u8 secreto[32], const u8 resumen[32], u8 firma[256])
{
	u8 p[64];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct sesion s;
	struct orden o = { .cc = CC_SIGN, .nh = 1, .auth = AUTH_SESION };
	struct lec l;
	const u8 *f;
	u16 nf;
	int rc;

	rc = iniciar_sesion(t, SE_HMAC, 1, &s);
	if (rc)
		return rc;
	e2b(&e, resumen, 32);
	e16(&e, ALG_RSASSA);
	e16(&e, ALG_SHA256);
	e16(&e, ST_HASHCHECK);		/* ticket nulo: el resumen no es del TPM */
	e32(&e, RH_NULL);
	e16(&e, 0);
	o.handles[0] = k;
	o.nombres[0] = nombre_k;
	o.nnombres[0] = 34;
	o.params = p;
	o.nparams = e.n;
	o.ses = &s;
	o.valor = secreto;
	o.nvalor = SL_TAM_SECRETO;
	rc = ejecutar(t, &o);
	if (rc) {
		sl_vaciar(t, s.handle);
		return rc;
	}
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	l16(&l);
	l16(&l);
	f = l2b(&l, &nf);
	if (l.mal || nf != 256)
		return -EPROTO;
	memcpy(firma, f, 256);
	return 0;
}

/*
 * Política de O, calculada por el TPM con una sesión de prueba:
 *   PolicyAuthorize(K)   -> cualquier aprobación local firmada por K
 *   PolicyPCR(fijos)     -> y los PCR fijos con su valor de ahora
 */
static int digest_politica(struct sl_tpm *t, const u8 nombre_k[34],
			   const struct sl_pcrs *fijos, u8 digest[32])
{
	static const u8 ticket_nulo[] = { ST_VERIFIED >> 8, ST_VERIFIED & 0xff,
					  0x40, 0x00, 0x00, 0x07, 0x00, 0x00 };
	struct sesion s;
	struct orden o = { .cc = CC_POLICY_GET_DIGEST, .nh = 1 };
	struct lec l;
	const u8 *d;
	u16 nd;
	int rc;

	rc = iniciar_sesion(t, SE_TRIAL, 0, &s);
	if (rc)
		return rc;
	/* En una sesión de prueba el TPM no comprueba ni la política ni el ticket. */
	rc = politica_autorizar(t, s.handle, NULL, 0, nombre_k, ticket_nulo,
				sizeof(ticket_nulo));
	if (!rc)
		rc = politica_pcr(t, s.handle, fijos);
	if (rc)
		goto fin;
	o.handles[0] = s.handle;
	rc = ejecutar(t, &o);
	if (rc)
		goto fin;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	d = l2b(&l, &nd);
	if (l.mal || nd != 32) {
		rc = -EPROTO;
		goto fin;
	}
	memcpy(digest, d, 32);
fin:
	sl_vaciar(t, s.handle);
	return rc;
}

static void a_be64(u8 *b, u64 v)
{
	p32(b, (u32)(v >> 32));
	p32(b + 4, (u32)v);
}

/* -- Estado de propiedad en NV (SPEC 13) ------------------------------------- */
static int rsa_de_publica(const struct sl_blob *pub, u32 *atributos, u16 *npolitica,
			  u8 modulo[256]);
static int cargar_rsa(struct sl_tpm *t, const u8 modulo[256], u32 atributos,
		      u16 esquema, u32 *handle, u8 nombre[34]);
#define BUILD_BUG_ON_SL(c) ((void)sizeof(char[1 - 2 * !!(c)]))

static void nombre_estado(int escrito, u8 nombre[34])
{
	u8 b[32];
	struct esc e = { b, 0, sizeof(b), 0 };

	e32(&e, SL_NV_ESTADO);
	e16(&e, ALG_SHA256);
	e32(&e, NV_ATR_ESTADO | (escrito ? NV_WRITTEN : 0));
	e16(&e, 0);
	e16(&e, (u16)sizeof(struct sl_estado));
	nombre_de(b, e.n, nombre);
}

static int nv_estado_borrar(struct sl_tpm *t)
{
	struct orden o = { .cc = CC_NV_UNDEFINE, .nh = 2, .auth = AUTH_PW };

	o.handles[0] = RH_OWNER;
	o.handles[1] = SL_NV_ESTADO;
	return ejecutar(t, &o);
}

static int nv_estado_definir(struct sl_tpm *t, struct sesion *s, const u8 secreto[32])
{
	u8 p[64];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_NV_DEFINE, .nh = 1, .auth = AUTH_SESION,
			   .atributos = SA_DESCIFRAR | SA_CONTINUAR };
	int rc;

	e2b(&e, secreto, SL_TAM_SECRETO);
	e16(&e, 4 + 2 + 4 + 2 + 2);
	e32(&e, SL_NV_ESTADO);
	e16(&e, ALG_SHA256);
	e32(&e, NV_ATR_ESTADO);
	e16(&e, 0);
	e16(&e, (u16)sizeof(struct sl_estado));
	o.handles[0] = RH_OWNER;
	o.nombres[0] = nombre_owner;
	o.nnombres[0] = 4;
	o.params = p;
	o.nparams = e.n;
	o.ses = s;
	rc = ejecutar(t, &o);
	sl_borrar(p, sizeof(p));
	return rc;
}

/* HMAC con S del estado; monta el mensaje en t->tmp. */
static void mac_estado(struct sl_tpm *t, const u8 secreto[32], const struct sl_estado *e,
		       u8 mac[32])
{
	static const char pre[] = "signet-estado";
	const size_t n = sizeof(pre) - 1 + sizeof(struct sl_estado) - 32;

	BUILD_BUG_ON_SL(n > sizeof(t->tmp));
	memcpy(t->tmp, pre, sizeof(pre) - 1);
	memcpy(t->tmp + sizeof(pre) - 1, e, sizeof(*e) - 32);
	sl_hmac_sha256(secreto, SL_TAM_SECRETO, t->tmp, n, mac);
}

/* Lee o escribe el índice del estado por trozos, autorizado con S. */
static int nv_estado_es(struct sl_tpm *t, const u8 secreto[32], u8 *datos, int escribir)
{
	const size_t tam = sizeof(struct sl_estado);
	u8 *p = t->tmp, nombre[34];
	struct sesion s;
	struct orden o;
	struct esc e;
	struct lec l;
	const u8 *x;
	size_t hecho;
	u16 trozo, nx;
	int rc, escrito = !escribir;

	for (hecho = 0; hecho < tam; hecho += trozo) {
		trozo = tam - hecho > 512 ? 512 : (u16)(tam - hecho);
		rc = iniciar_sesion(t, SE_HMAC, 1, &s);
		if (rc)
			return rc;
		/* Antes de la primera escritura el índice no tiene TPMA_NV_WRITTEN
		 * y su nombre es otro: si falla con uno, se prueba con el otro. */
		nombre_estado(escrito, nombre);
		e = (struct esc){ p, 0, 2 + 512 + 2, 0 };
		if (escribir) {
			e2b(&e, datos + hecho, trozo);
			e16(&e, (u16)hecho);
			o = (struct orden){ .cc = CC_NV_WRITE, .nh = 2, .auth = AUTH_SESION };
		} else {
			e16(&e, trozo);
			e16(&e, (u16)hecho);
			o = (struct orden){ .cc = CC_NV_READ, .nh = 2, .auth = AUTH_SESION };
		}
		o.handles[0] = SL_NV_ESTADO;
		o.handles[1] = SL_NV_ESTADO;
		o.nombres[0] = nombre;
		o.nombres[1] = nombre;
		o.nnombres[0] = 34;
		o.nnombres[1] = 34;
		o.params = p;
		o.nparams = e.n;
		o.ses = &s;
		o.valor = secreto;
		o.nvalor = SL_TAM_SECRETO;
		rc = ejecutar(t, &o);
		if (rc && escribir && !hecho && !escrito) {
			/* ya estaba escrito: con el otro nombre */
			sl_vaciar(t, s.handle);
			escrito = 1;
			trozo = 0;
			continue;
		}
		if (rc) {
			sl_vaciar(t, s.handle);
			return rc;
		}
		escrito = 1;
		if (!escribir) {
			l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
			x = l2b(&l, &nx);
			if (l.mal || nx != trozo)
				return -EPROTO;
			memcpy(datos + hecho, x, trozo);
		}
	}
	return 0;
}

int sl_estado_leer(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		   struct sl_estado *e)
{
	u8 mac[32];

	if (nv_estado_es(t, secreto, (u8 *)e, 0))
		return SL_E_ESTADO;
	mac_estado(t, secreto, e, mac);
	if (memcmp(e->magia, "SGE3", 4) || distintos(mac, e->mac, 32) ||
	    e->nemparejados > SL_MAX_EMPAREJADOS || e->ncopias > SL_MAX_COPIAS ||
	    e->nliberadas > SL_MAX_LIBERADAS || e->nprestados > SL_MAX_PRESTAMOS ||
	    e->nrecibidos > SL_MAX_PRESTAMOS)
		return SL_E_ESTADO;
	return 0;
}

int sl_estado_escribir(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		       struct sl_estado *e)
{
	mac_estado(t, secreto, e, e->mac);
	return nv_estado_es(t, secreto, (u8 *)e, 1);
}

struct sl_emparejado *sl_estado_buscar(struct sl_estado *e, const u8 id[8])
{
	int i;

	for (i = 0; i < e->nemparejados; i++)
		if (!memcmp(e->emparejados[i].id, id, 8))
			return &e->emparejados[i];
	return NULL;
}

int sl_estado_emparejar(struct sl_estado *e, const u8 id[8], const u8 nombre_k[34],
			u8 nivel)
{
	struct sl_emparejado *x = sl_estado_buscar(e, id);

	if (!x) {
		if (e->nemparejados >= SL_MAX_EMPAREJADOS)
			return SL_E_LLENO;
		x = &e->emparejados[e->nemparejados++];
	}
	memcpy(x->id, id, 8);
	memcpy(x->nombre_k, nombre_k, 34);
	x->nivel = nivel;
	return 0;
}

int sl_estado_anotar_copia(struct sl_estado *e, const u8 compra[16], const u8 serie[8],
			   const u8 id[8])
{
	struct sl_copia *c;

	if (e->ncopias >= SL_MAX_COPIAS)
		return SL_E_LLENO;
	c = &e->copias[e->ncopias++];
	memcpy(c->compra, compra, 16);
	memcpy(c->serie, serie, 8);
	memcpy(c->dispositivo, id, 8);
	return 0;
}

int sl_estado_quitar_copia(struct sl_estado *e, const u8 serie[8], const u8 id[8])
{
	int i;

	for (i = 0; i < e->ncopias; i++) {
		if (memcmp(e->copias[i].serie, serie, 8) || memcmp(e->copias[i].dispositivo, id, 8))
			continue;
		e->copias[i] = e->copias[--e->ncopias];
		memset(&e->copias[e->ncopias], 0, sizeof(e->copias[0]));
		return 0;
	}
	return SL_E_RECIBO;
}

int sl_estado_copias_de(const struct sl_estado *e, const u8 id[8])
{
	int i, n = 0;

	for (i = 0; i < e->ncopias; i++)
		n += !memcmp(e->copias[i].dispositivo, id, 8);
	return n;
}

int sl_estado_desemparejar(struct sl_estado *e, const u8 id[8], int sin_recibo)
{
	int i;

	for (i = 0; i < e->nemparejados; i++)
		if (!memcmp(e->emparejados[i].id, id, 8))
			break;
	if (i == e->nemparejados)
		return SL_E_RECIBO;
	if (sl_estado_copias_de(e, id)) {
		/* Sin sus recibos solo se puede un número limitado de veces: si no,
		 * desemparejar y volver a emparejar daría copias sin límite. */
		if (!sin_recibo || e->nanulaciones >= SL_MAX_ANULACIONES)
			return SL_E_COPIAS;
		e->nanulaciones++;
		for (int j = e->ncopias - 1; j >= 0; j--)
			if (!memcmp(e->copias[j].dispositivo, id, 8)) {
				e->copias[j] = e->copias[--e->ncopias];
				memset(&e->copias[e->ncopias], 0, sizeof(e->copias[0]));
			}
	}
	e->emparejados[i] = e->emparejados[--e->nemparejados];
	memset(&e->emparejados[e->nemparejados], 0, sizeof(e->emparejados[0]));
	return 0;
}

int sl_estado_liberada(const struct sl_estado *e, const u8 serie[8])
{
	int i;

	for (i = 0; i < e->nliberadas; i++)
		if (!memcmp(e->liberadas[i], serie, 8))
			return 1;
	return 0;
}

int sl_estado_liberar(struct sl_estado *e, const u8 serie[8])
{
	if (sl_estado_liberada(e, serie))
		return 0;
	if (e->nliberadas >= SL_MAX_LIBERADAS)
		return SL_E_LLENO;
	memcpy(e->liberadas[e->nliberadas++], serie, 8);
	return 0;
}

void sl_id_compra(const u8 *licencia, size_t n, u8 compra[16])
{
	u8 h[32];

	sl_sha256(licencia, n, h);
	memcpy(compra, h, 16);
}

int sl_id_binario(const struct sl_blob *d_pub, u8 id[8])
{
	char hex[17];
	int i;

	if (sl_id_dispositivo(d_pub, hex))
		return -EINVAL;
	for (i = 0; i < 8; i++) {
		u8 a = (u8)hex[2 * i], b = (u8)hex[2 * i + 1];

		a = a <= '9' ? a - '0' : a - 'a' + 10;
		b = b <= '9' ? b - '0' : b - 'a' + 10;
		id[i] = (u8)(a << 4 | b);
	}
	return 0;
}

void sl_etiqueta_copia(const u8 *reglas, size_t n, const u8 serie[8], u8 etiqueta[33])
{
	static const char hex[] = "0123456789abcdef";
	u8 b[64 + 8], h[32];
	int i;

	if (n > 64)
		n = 64;
	memcpy(b, reglas, n);
	memcpy(b + n, serie, 8);
	sl_sha256(b, n + 8, h);
	for (i = 0; i < 16; i++) {
		etiqueta[2 * i] = (u8)hex[h[i] >> 4];
		etiqueta[2 * i + 1] = (u8)hex[h[i] & 15];
	}
	etiqueta[32] = 0;
}

static void mensaje_recibo(const u8 compra[16], const u8 serie[8], const u8 id[8],
			   u8 resumen[32])
{
	u8 b[17 + 16 + 8 + 8];

	memcpy(b, "signet-liberacion", 17);
	memcpy(b + 17, compra, 16);
	memcpy(b + 33, serie, 8);
	memcpy(b + 41, id, 8);
	sl_sha256(b, sizeof(b), resumen);
}

int sl_firmar_recibo(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		     const u8 compra[16], const u8 serie[8], const u8 id[8],
		     u8 recibo[SL_TAM_RECIBO])
{
	u8 resumen[32], nombre_k[34];
	u32 hk = 0;
	int rc;

	mensaje_recibo(compra, serie, id, resumen);
	rc = sl_primaria(t);
	if (rc)
		return rc;
	rc = cargar(t, k_pub, k_priv, &hk, nombre_k);
	sl_soltar(t);
	if (!rc)
		rc = firmar_k(t, hk, nombre_k, secreto, resumen, recibo + 36);
	sl_vaciar(t, hk);
	if (rc)
		return rc;
	memcpy(recibo, "SGB1", 4);
	memcpy(recibo + 4, compra, 16);
	memcpy(recibo + 20, serie, 8);
	memcpy(recibo + 28, id, 8);
	return 0;
}

int sl_verificar_recibo(struct sl_tpm *t, const struct sl_blob *k_pub,
			const u8 nombre_k[34], const u8 recibo[SL_TAM_RECIBO])
{
	u8 resumen[32], nombre[34], modulo[256];
	u32 atr, h = 0;
	u16 pol;
	int rc;

	if (memcmp(recibo, "SGB1", 4) || sl_nombre_de_publica(k_pub, nombre) ||
	    distintos(nombre, nombre_k, 34) || rsa_de_publica(k_pub, &atr, &pol, modulo))
		return SL_E_RECIBO;
	mensaje_recibo(recibo + 4, recibo + 20, recibo + 28, resumen);
	rc = cargar_rsa(t, modulo, OBJ_USERWITHAUTH | OBJ_SIGN, ALG_RSASSA, &h, nombre);
	if (!rc)
		rc = verificar(t, h, resumen, recibo + 36, NULL, NULL);
	sl_vaciar(t, h);
	return rc ? SL_E_RECIBO : 0;
}

int sl_aprovisionar(struct sl_tpm *t, const struct sl_pcrs *fase,
		    const struct sl_pcrs *fijos,
		    u8 secreto[SL_TAM_SECRETO], u64 *base,
		    struct sl_blob *d_pub, struct sl_blob *d_priv,
		    struct sl_blob *k_pub, struct sl_blob *k_priv,
		    struct sl_blob *o_pub, struct sl_blob *o_priv,
		    struct sl_blob crea[4])
{
	u8 pol[32], pl[96], nombre_k[34], datos[SL_TAM_SECRETO + 8];
	struct esc e;
	struct sesion s = { 0 };
	int rc;

	rc = sl_aleatorio(secreto, SL_TAM_SECRETO);
	if (rc)
		return rc;
	/* El TPM quita los ceros finales de un authValue: que no los haya. */
	secreto[SL_TAM_SECRETO - 1] |= 1;

	rc = sl_primaria(t);
	if (rc)
		goto fin;
	rc = iniciar_sesion(t, SE_HMAC, 1, &s);
	if (rc)
		goto fin;

	/* Contador nuevo (si había uno de un aprovisionamiento anterior, fuera:
	 * el TPM lo recrea con un valor >= que cualquier contador anterior). */
	nv_borrar(t);
	nv_estado_borrar(t);
	rc = nv_definir(t, &s, secreto);
	if (!rc)
		rc = nv_incrementar(t, &s, secreto, 0);
	if (!rc)
		rc = nv_estado_definir(t, &s, secreto);
	if (!rc) {
		struct sl_estado *e = (struct sl_estado *)t->certs;

		BUILD_BUG_ON_SL(sizeof(struct sl_estado) > SL_TAM_CERTS);
		memset(e, 0, sizeof(*e));
		memcpy(e->magia, "SGE3", 4);
		rc = sl_estado_escribir(t, secreto, e);
	}
	if (!rc)
		rc = sl_contador(t, base);
	if (rc)
		goto fin;

	/* D: RSA-2048 de descifrado, authValue = S. */
	e = (struct esc){ pl, 0, sizeof(pl), 0 };
	e16(&e, ALG_RSA);
	e16(&e, ALG_SHA256);
	e32(&e, OBJ_FIXEDTPM | OBJ_FIXEDPARENT | OBJ_SENSITIVEDATAORIGIN |
		OBJ_USERWITHAUTH | OBJ_NODA | OBJ_DECRYPT);
	e16(&e, 0);
	e16(&e, ALG_NULL);
	e16(&e, ALG_NULL);
	e16(&e, 2048);
	e32(&e, 0);
	e16(&e, 0);
	rc = crear(t, &s, 0, pl, e.n, secreto, SL_TAM_SECRETO, NULL, 0, fase,
		   d_pub, d_priv, crea ? &crea[0] : NULL, crea ? &crea[1] : NULL);
	if (rc)
		goto fin;

	/* K: RSA-2048 de firma, authValue = S. Firma las aprobaciones locales. */
	e = (struct esc){ pl, 0, sizeof(pl), 0 };
	e16(&e, ALG_RSA);
	e16(&e, ALG_SHA256);
	e32(&e, OBJ_FIXEDTPM | OBJ_FIXEDPARENT | OBJ_SENSITIVEDATAORIGIN |
		OBJ_USERWITHAUTH | OBJ_NODA | OBJ_SIGN);
	e16(&e, 0);
	e16(&e, ALG_NULL);
	e16(&e, ALG_RSASSA);
	e16(&e, ALG_SHA256);
	e16(&e, 2048);
	e32(&e, 0);
	e16(&e, 0);
	rc = crear(t, &s, 0, pl, e.n, secreto, SL_TAM_SECRETO, NULL, 0, fase,
		   k_pub, k_priv, crea ? &crea[2] : NULL, crea ? &crea[3] : NULL);
	if (rc)
		goto fin;
	nombre_de(k_pub->datos + 2, k_pub->n - 2u, nombre_k);
	rc = digest_politica(t, nombre_k, fijos, pol);
	if (rc)
		goto fin;

	/* O: S y la base del contador, sellados con la política de arriba. */
	memcpy(datos, secreto, SL_TAM_SECRETO);
	a_be64(datos + SL_TAM_SECRETO, *base);
	e = (struct esc){ pl, 0, sizeof(pl), 0 };
	e16(&e, ALG_KEYEDHASH);
	e16(&e, ALG_SHA256);
	e32(&e, OBJ_FIXEDTPM | OBJ_FIXEDPARENT | OBJ_NODA);
	e2b(&e, pol, 32);
	e16(&e, ALG_NULL);
	e16(&e, 0);
	rc = crear(t, &s, 1, pl, e.n, NULL, 0, datos, sizeof(datos), NULL, o_pub, o_priv,
		   NULL, NULL);
	sl_borrar(datos, sizeof(datos));
	if (!rc)
		s.handle = 0;		/* la última orden ha cerrado la sesión */
fin:
	sl_vaciar(t, s.handle);
	sl_soltar(t);
	if (rc)
		sl_borrar(secreto, SL_TAM_SECRETO);
	return rc;
}

int sl_sellar_o(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO], u64 base,
		const u8 politica[32], struct sl_blob *o_pub, struct sl_blob *o_priv)
{
	u8 pl[96], datos[SL_TAM_SECRETO + 8];
	struct esc e = { pl, 0, sizeof(pl), 0 };
	struct sesion s = { 0 };
	int rc;

	rc = sl_primaria(t);
	if (rc)
		return rc;
	rc = iniciar_sesion(t, SE_HMAC, 1, &s);
	if (rc)
		goto fin;
	/* El mismo O que al aprovisionar, con otra política. */
	memcpy(datos, secreto, SL_TAM_SECRETO);
	a_be64(datos + SL_TAM_SECRETO, base);
	e16(&e, ALG_KEYEDHASH);
	e16(&e, ALG_SHA256);
	e32(&e, OBJ_FIXEDTPM | OBJ_FIXEDPARENT | OBJ_NODA);
	e2b(&e, politica, 32);
	e16(&e, ALG_NULL);
	e16(&e, 0);
	rc = crear(t, &s, 1, pl, e.n, NULL, 0, datos, sizeof(datos), NULL, o_pub, o_priv,
		   NULL, NULL);
	sl_borrar(datos, sizeof(datos));
	if (!rc)
		s.handle = 0;
fin:
	sl_vaciar(t, s.handle);
	sl_soltar(t);
	return rc;
}

int sl_politica_de_publica(const struct sl_blob *pub, u8 politica[32])
{
	struct lec l = { pub->datos, pub->n, 0, 0 };
	const u8 *p;
	u16 n;

	l16(&l);			/* tamaño del TPM2B */
	l16(&l);			/* tipo */
	l16(&l);			/* nameAlg */
	l32(&l);			/* atributos */
	p = l2b(&l, &n);
	if (l.mal || n != 32)
		return -EINVAL;
	memcpy(politica, p, 32);
	return 0;
}

int sl_nombre_de_publica(const struct sl_blob *pub, u8 nombre[34])
{
	if (pub->n < 4 || (u16)(pub->datos[0] << 8 | pub->datos[1]) != pub->n - 2u)
		return -EINVAL;
	nombre_de(pub->datos + 2, pub->n - 2u, nombre);
	return 0;
}

int sl_desprecintar(struct sl_tpm *t, const struct sl_pcrs *fase,
		    const struct sl_pcrs *fijos,
		    const struct sl_aprobacion_local *al,
		    const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		    const struct sl_blob *o_pub, const struct sl_blob *o_priv,
		    u8 secreto[SL_TAM_SECRETO], u64 *base)
{
	struct sesion s = { 0 };
	struct orden o = { .cc = CC_UNSEAL, .nh = 1, .auth = AUTH_SESION,
			   .atributos = SA_CIFRAR };
	u8 nombre[34], nombre_k[34], pol[32], resumen[32], ticket[TAM_TICKET];
	size_t nticket = 0;
	u32 h = 0, hk = 0;
	struct lec l;
	const u8 *d;
	u16 nd;
	int rc;

	rc = sl_primaria(t);
	if (rc)
		return rc;
	/* La sesión, antes de cargar O y K: abrirla con sal ocupa un hueco más. */
	rc = iniciar_sesion(t, SE_POLICY, 1, &s);
	if (!rc)
		rc = cargar(t, o_pub, o_priv, &h, nombre);
	if (!rc)
		rc = cargar(t, k_pub, k_priv, &hk, nombre_k);
	if (rc)
		goto fin;
	/* ¿Firmó K esta aprobación local? */
	sl_politica_local(fase, al->pcr, al->umbral, pol);
	sl_sha256(pol, 32, resumen);
	rc = verificar(t, hk, resumen, al->firma, ticket, &nticket);
	if (rc)
		goto fin;
	/*
	 * La sesión acumula el estado real: el PCR de fase y que el contador no
	 * supere el umbral. PolicyAuthorize solo pasa si coincide con lo firmado.
	 */
	rc = politica_pcr(t, s.handle, fase);
	if (!rc)
		rc = politica_nv(t, s.handle, al->umbral);
	if (!rc)
		rc = politica_autorizar(t, s.handle, pol, 32, nombre_k, ticket, nticket);
	if (!rc)
		rc = politica_pcr(t, s.handle, fijos);
	if (rc)
		goto fin;
	o.handles[0] = h;
	o.nombres[0] = nombre;
	o.nnombres[0] = 34;
	o.ses = &s;
	rc = ejecutar(t, &o);
	if (rc)
		goto fin;
	s.handle = 0;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	d = l2b(&l, &nd);
	if (l.mal || nd != SL_TAM_SECRETO + 8) {
		rc = -EPROTO;
		goto fin;
	}
	memcpy(secreto, d, SL_TAM_SECRETO);
	*base = (u64)g32(d + SL_TAM_SECRETO) << 32 | g32(d + SL_TAM_SECRETO + 4);
	sl_borrar(o.rparams, o.nrparams);
fin:
	sl_vaciar(t, s.handle);
	sl_vaciar(t, hk);
	sl_vaciar(t, h);
	sl_soltar(t);
	return rc;
}

/* Mensajes que firma la autoridad (con separación de dominio). */
void sl_mensaje_aprobacion(const struct sl_aprobacion *ap, u8 resumen[32])
{
	u8 b[17 + 32 + 4];
	struct esc e = { b, 0, sizeof(b), 0 };

	e_bytes(&e, "signet-aprobacion", 17);
	e_bytes(&e, ap->pcr, 32);
	e32(&e, ap->version);
	sl_sha256(b, e.n, resumen);
}

void sl_mensaje_revocacion(const struct sl_revocacion *rv, u8 resumen[32])
{
	u8 b[17 + 4];
	struct esc e = { b, 0, sizeof(b), 0 };

	e_bytes(&e, "signet-revocacion", 17);
	e32(&e, rv->hasta);
	sl_sha256(b, e.n, resumen);
}

static int firma_de_autoridad(struct sl_tpm *t, const struct sl_autoridad *a,
			      const u8 resumen[32], const u8 firma[256])
{
	u8 nombre[34];
	u32 ha = 0;
	int rc;

	rc = cargar_autoridad(t, a, &ha, nombre);
	if (!rc)
		rc = verificar(t, ha, resumen, firma, NULL, NULL);
	sl_vaciar(t, ha);
	return rc;
}

int sl_convertir(struct sl_tpm *t, const struct sl_autoridad *a,
		 const struct sl_pcrs *fase, const u8 secreto[SL_TAM_SECRETO],
		 u64 base, const struct sl_aprobacion *ap,
		 const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		 struct sl_aprobacion_local *al)
{
	u8 resumen[32];
	int rc;

	sl_mensaje_aprobacion(ap, resumen);
	rc = firma_de_autoridad(t, a, resumen, ap->firma);
	if (rc)
		return rc;
	return sl_aprobar_local(t, fase, secreto, base, ap->pcr, ap->version,
				k_pub, k_priv, al);
}

int sl_aprobar_local(struct sl_tpm *t, const struct sl_pcrs *fase,
		     const u8 secreto[SL_TAM_SECRETO], u64 base, const u8 pcr[32],
		     u32 version, const struct sl_blob *k_pub,
		     const struct sl_blob *k_priv, struct sl_aprobacion_local *al)
{
	u8 resumen[32], pol[32], nombre_k[34];
	u32 hk = 0;
	int rc;

	rc = sl_primaria(t);
	if (rc)
		return rc;
	rc = cargar(t, k_pub, k_priv, &hk, nombre_k);
	if (rc)
		goto fin;
	memcpy(al->pcr, pcr, 32);
	al->umbral = base + version;
	sl_politica_local(fase, al->pcr, al->umbral, pol);
	sl_sha256(pol, 32, resumen);
	rc = firmar_k(t, hk, nombre_k, secreto, resumen, al->firma);
fin:
	sl_vaciar(t, hk);
	sl_soltar(t);
	return rc;
}

int sl_revocar(struct sl_tpm *t, const struct sl_autoridad *a,
	       const u8 secreto[SL_TAM_SECRETO], u64 base,
	       const struct sl_revocacion *rv, u64 *contador)
{
	struct sesion s = { 0 };
	u8 resumen[32];
	u64 c, objetivo = base + rv->hasta;
	int rc;

	sl_mensaje_revocacion(rv, resumen);
	rc = firma_de_autoridad(t, a, resumen, rv->firma);
	if (!rc)
		rc = sl_contador(t, &c);
	if (rc)
		return rc;
	if (objetivo > c + 4096)	/* un contador NV solo sube de uno en uno */
		return -EINVAL;
	if (c < objetivo) {
		/* La sesión con sal necesita la EK comprobada (sl_primaria). */
		rc = sl_primaria(t);
		if (!rc)
			rc = iniciar_sesion(t, SE_HMAC, 1, &s);
		while (!rc && c < objetivo) {
			rc = nv_incrementar(t, &s, secreto, 1);
			c++;
		}
		sl_vaciar(t, s.handle);
		sl_soltar(t);
	}
	if (!rc)
		rc = sl_contador(t, contador);
	return rc;
}

int sl_reiniciar_pcr(struct sl_tpm *t, unsigned int pcr)
{
	struct orden o = { .cc = CC_PCR_RESET, .nh = 1, .auth = AUTH_PW };

	o.handles[0] = pcr;
	return ejecutar(t, &o);
}

int sl_partir_der(const u8 *b, size_t n, struct sl_der *der, int max)
{
	size_t p = 0, l, cab;
	int k = 0;

	while (p + 4 <= n && k < max && b[p] == 0x30) {
		if (b[p + 1] < 0x80) {
			l = b[p + 1];
			cab = 2;
		} else if (b[p + 1] == 0x81) {
			l = b[p + 2];
			cab = 3;
		} else if (b[p + 1] == 0x82) {
			l = (size_t)b[p + 2] << 8 | b[p + 3];
			cab = 4;
		} else {
			break;
		}
		if (cab + l > n - p)
			break;
		der[k++] = (struct sl_der){ b + p, cab + l };
		p += cab + l;
	}
	return k;
}

int sl_extender(struct sl_tpm *t, unsigned int pcr, const char *suceso)
{
	u8 p[64], d[32];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_PCR_EXTEND, .nh = 1, .auth = AUTH_PW };

	sl_sha256((const u8 *)suceso, strlen(suceso), d);
	e32(&e, 1);
	e16(&e, ALG_SHA256);
	e_bytes(&e, d, 32);
	o.handles[0] = pcr;
	o.params = p;
	o.nparams = e.n;
	return ejecutar(t, &o);
}

int sl_desenvolver(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		   const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		   const u8 *licencia, size_t nlicencia,
		   const u8 *etiqueta, size_t netiqueta,
		   u8 *clave, size_t cap, size_t *nclave)
{
	u8 *p = t->tmp, nombre[34];
	struct esc e = { p, 0, sizeof(t->tmp), 0 };
	struct sesion s = { 0 };
	struct orden o = { .cc = CC_RSA_DECRYPT, .nh = 1, .auth = AUTH_SESION,
			   .atributos = SA_CIFRAR };
	u32 h = 0;
	struct lec l;
	const u8 *m;
	u16 nm;
	int rc;

	if (nlicencia > 512 || netiqueta > 64 ||
	    (netiqueta && etiqueta[netiqueta - 1] != 0))
		return -EINVAL;
	e2b(&e, licencia, (u16)nlicencia);
	e16(&e, ALG_OAEP);
	e16(&e, ALG_SHA256);
	e2b(&e, etiqueta, (u16)netiqueta);

	rc = sl_primaria(t);
	if (rc)
		return rc;
	rc = cargar(t, d_pub, d_priv, &h, nombre);
	if (rc)
		goto fin;
	rc = iniciar_sesion(t, SE_HMAC, 1, &s);
	if (rc)
		goto fin;
	o.handles[0] = h;
	o.nombres[0] = nombre;
	o.nnombres[0] = 34;
	o.params = p;
	o.nparams = e.n;
	o.ses = &s;
	o.valor = secreto;
	o.nvalor = SL_TAM_SECRETO;
	rc = ejecutar(t, &o);
	if (rc)
		goto fin;
	s.handle = 0;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	m = l2b(&l, &nm);
	if (l.mal || nm > cap) {
		rc = -EPROTO;
		goto fin;
	}
	memcpy(clave, m, nm);
	*nclave = nm;
	sl_borrar(o.rparams, o.nrparams);
fin:
	sl_vaciar(t, s.handle);
	sl_vaciar(t, h);
	sl_soltar(t);
	return rc;
}

/* -- Identidad y etiqueta --------------------------------------------------- */
int sl_id_dispositivo(const struct sl_blob *d_pub, char id[17])
{
	struct lec l;
	const u8 *n;
	u16 nn, bits;
	u32 exp;

	if (!blob_valido(d_pub))
		return -EINVAL;
	l = (struct lec){ d_pub->datos + 2, d_pub->n - 2u, 0, 0 };
	if (l16(&l) != ALG_RSA)
		return -EINVAL;
	l16(&l);
	l32(&l);
	l2b(&l, &nn);
	if (l16(&l) != ALG_NULL) {
		l16(&l);
		l16(&l);
	}
	if (l16(&l) != ALG_NULL)
		l16(&l);
	bits = l16(&l);
	exp = l32(&l);
	n = l2b(&l, &nn);
	if (l.mal || bits != 2048 || nn != 256 || (exp != 0 && exp != 65537))
		return -EINVAL;
	return sl_id_de_modulo(n, id) ? -EINVAL : 0;
}

void sl_etiqueta_reglas(const u8 *reglas, size_t n, u8 etiqueta[SL_TAM_ETIQUETA])
{
	u8 h[32];

	sl_sha256(reglas, n, h);
	sl_a_hex(h, 16, (char *)etiqueta);	/* 32 caracteres y el '\0' */
}

/* -- Formatos de archivo (big-endian) ---------------------------------------
 *   aprobación  "SGA1" | pcr (32) | versión u32 | firma (256)      296 bytes
 *   local       "SGL1" | pcr (32) | umbral u64  | firma (256)      300 bytes
 *   revocación  "SGV1" | hasta u32 | firma (256)                   264 bytes
 */
int sl_leer_aprobacion(const u8 *b, size_t n, struct sl_aprobacion *ap)
{
	if (n != SL_TAM_APROBACION || memcmp(b, "SGA1", 4))
		return -EINVAL;
	memcpy(ap->pcr, b + 4, 32);
	ap->version = g32(b + 36);
	memcpy(ap->firma, b + 40, 256);
	return 0;
}

int sl_leer_local(const u8 *b, size_t n, struct sl_aprobacion_local *al)
{
	if (n != SL_TAM_LOCAL || memcmp(b, "SGL1", 4))
		return -EINVAL;
	memcpy(al->pcr, b + 4, 32);
	al->umbral = (u64)g32(b + 36) << 32 | g32(b + 40);
	memcpy(al->firma, b + 44, 256);
	return 0;
}

void sl_escribir_local(const struct sl_aprobacion_local *al, u8 b[SL_TAM_LOCAL])
{
	memcpy(b, "SGL1", 4);
	memcpy(b + 4, al->pcr, 32);
	a_be64(b + 36, al->umbral);
	memcpy(b + 44, al->firma, 256);
}

int sl_leer_revocacion(const u8 *b, size_t n, struct sl_revocacion *rv)
{
	if (n != SL_TAM_REVOCACION || memcmp(b, "SGV1", 4))
		return -EINVAL;
	rv->hasta = g32(b + 4);
	memcpy(rv->firma, b + 8, 256);
	return 0;
}

/* PCR_Read de un PCR del banco SHA-256. */
int sl_leer_pcr(struct sl_tpm *t, unsigned int pcr, u8 valor[32])
{
	struct sl_pcrs sel = { { 0 } };
	u8 p[16];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_PCR_READ, .auth = AUTH_SESION,
			   .atributos = SA_AUDITAR };
	struct sesion ses;
	struct lec l;
	const u8 *d;
	u32 n;
	u16 nd;
	int rc;

	/* Sin handles que autorizar: la sesión va como auditoría, y su HMAC
	 * autentica la respuesta. */
	rc = sesion_para_leer(t, &ses);
	if (rc)
		return rc;
	sl_pcrs_poner(&sel, pcr);
	e_pcrs(&e, &sel);
	o.params = p;
	o.nparams = e.n;
	o.ses = &ses;
	rc = ejecutar(t, &o);
	if (rc) {
		sl_vaciar(t, ses.handle);
		return rc;
	}
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	l32(&l);			/* pcrUpdateCounter */
	n = l32(&l);			/* pcrSelectionOut */
	while (n--) {
		u8 tam;

		l16(&l);
		tam = l8(&l);
		l_bytes(&l, tam);
	}
	if (l32(&l) != 1)		/* pcrValues */
		return -EPROTO;
	d = l2b(&l, &nd);
	if (l.mal || nd != 32)
		return -EPROTO;
	memcpy(valor, d, 32);
	return 0;
}


/* -- Emparejamiento: reto, atestación y copia de la licencia (SPEC 13) ------- */

/* Atributos y módulo de una clave RSA-2048 (TPM2B_PUBLIC). */
static int rsa_de_publica(const struct sl_blob *pub, u32 *atributos, u16 *npolitica,
			  u8 modulo[256])
{
	struct lec l = { pub->datos, pub->n, 0, 0 };
	const u8 *m;
	u16 nm;

	l16(&l);
	if (l16(&l) != ALG_RSA || l16(&l) != ALG_SHA256)
		return -EINVAL;
	*atributos = l32(&l);
	l2b(&l, npolitica);
	if (l16(&l) != ALG_NULL) {		/* simétrico */
		l16(&l);
		l16(&l);
	}
	if (l16(&l) != ALG_NULL)		/* esquema */
		l16(&l);
	if (l16(&l) != 2048)
		return -EINVAL;
	l32(&l);				/* exponente (0 = 65537) */
	m = l2b(&l, &nm);
	if (l.mal || nm != 256)
		return -EINVAL;
	memcpy(modulo, m, 256);
	return 0;
}

/* Carga solo la parte pública de una clave RSA-2048. */
static int cargar_rsa(struct sl_tpm *t, const u8 modulo[256], u32 atributos,
		      u16 esquema, u32 *handle, u8 nombre[34])
{
	u8 pl[320], p[340];
	struct esc ep = { pl, 0, sizeof(pl), 0 };
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_LOAD_EXTERNAL, .nh_salida = 1 };
	int rc;

	e16(&ep, ALG_RSA);
	e16(&ep, ALG_SHA256);
	e32(&ep, atributos);
	e16(&ep, 0);
	e16(&ep, ALG_NULL);
	e16(&ep, esquema);
	if (esquema != ALG_NULL)
		e16(&ep, ALG_SHA256);
	e16(&ep, 2048);
	e32(&ep, 0);
	e2b(&ep, modulo, 256);
	e16(&e, 0);
	e2b(&e, pl, (u16)ep.n);
	e32(&e, RH_NULL);
	if (ep.mal || e.mal)
		return -E2BIG;
	o.params = p;
	o.nparams = e.n;
	rc = ejecutar(t, &o);
	if (rc)
		return rc;
	*handle = o.h_salida;
	nombre_de(pl, ep.n, nombre);
	return 0;
}

int sl_reto(const u8 ek_xy[64], const struct sl_blob *k_pub, struct sl_reto *r)
{
	static const u8 iv[16];
	u8 nombre[34], pub[64], z[32], semilla[32], kenc[16], kint[32], b[68];
	u8 *c = r->cred, *s = r->secreto;
	int rc;

	if (sl_nombre_de_publica(k_pub, nombre))
		return -EINVAL;
	rc = sl_aleatorio(r->nonce, 32) ?: sl_ecdh_p256(ek_xy, pub, z);
	if (rc)
		return rc;
	/* MakeCredential, como el TPM: semilla por ECDH con la EK; la credencial
	 * (el nonce) cifrada con KDFa("STORAGE", nombre de K) y con su HMAC. */
	kdfe(z, "IDENTITY", pub, ek_xy, semilla);
	kdfa(semilla, 32, "STORAGE", nombre, 34, NULL, 0, kenc, 16);
	kdfa(semilla, 32, "INTEGRITY", NULL, 0, NULL, 0, kint, 32);
	b[0] = 0;
	b[1] = 32;
	memcpy(b + 2, r->nonce, 32);
	rc = aes128_cfb(kenc, iv, b, 34, 1);
	if (rc)
		goto fin;
	memcpy(b + 34, nombre, 34);
	/* TPM2B_ID_OBJECT: HMAC(encIdentity || nombre) y encIdentity. */
	c[0] = 0;
	c[1] = 2 + 32 + 34;
	c[2] = 0;
	c[3] = 32;
	sl_hmac_sha256(kint, 32, b, 68, c + 4);
	memcpy(c + 36, b, 34);
	/* TPM2B_ENCRYPTED_SECRET: el punto efímero. */
	s[0] = 0;
	s[1] = 2 + 32 + 2 + 32;
	s[2] = 0;
	s[3] = 32;
	memcpy(s + 4, pub, 32);
	s[36] = 0;
	s[37] = 32;
	memcpy(s + 38, pub + 32, 32);
fin:
	sl_borrar(z, sizeof(z));
	sl_borrar(semilla, sizeof(semilla));
	sl_borrar(kenc, sizeof(kenc));
	sl_borrar(kint, sizeof(kint));
	return rc;
}

/* PolicySecret(endorsement): lo que pide la política de la EK. */
static int politica_endoso(struct sl_tpm *t, u32 sesion)
{
	u8 p[10];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o = { .cc = CC_POLICY_SECRET, .nh = 2, .auth = AUTH_PW };

	e16(&e, 0);	/* nonceTPM */
	e16(&e, 0);	/* cpHashA */
	e16(&e, 0);	/* policyRef */
	e32(&e, 0);	/* expiration */
	o.handles[0] = RH_ENDORSEMENT;
	o.handles[1] = sesion;
	o.params = p;
	o.nparams = e.n;
	return ejecutar(t, &o);
}

/* CertifyCreation(objeto) firmado por K (sesión con S). */
static int certificar_creacion(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
			       u32 hk, const u8 nk[34], u32 hobj, const u8 nobj[34],
			       const struct sl_blob *crea, const struct sl_blob *ticket,
			       const u8 datos[32], u8 *attest, u16 *nattest, u8 firma[256])
{
	struct sesion s = { 0 };
	u8 *p = t->tmp, h[32];
	struct esc e = { p, 0, sizeof(t->tmp), 0 };
	struct orden o = { .cc = CC_CERTIFY_CREATION, .nh = 2, .auth = AUTH_SESION };
	struct lec l;
	const u8 *x;
	u16 nx;
	int rc;

	if (crea->n < 2 || ticket->n < 8)
		return -EINVAL;
	sl_sha256(crea->datos + 2, crea->n - 2u, h);	/* creationHash */
	e2b(&e, datos, 32);
	e2b(&e, h, 32);
	e16(&e, ALG_RSASSA);
	e16(&e, ALG_SHA256);
	e_bytes(&e, ticket->datos, ticket->n);
	if (e.mal)
		return -E2BIG;
	rc = iniciar_sesion(t, SE_HMAC, 1, &s);
	if (rc)
		return rc;
	o.handles[0] = hk;
	o.handles[1] = hobj;
	o.nombres[0] = nk;
	o.nnombres[0] = 34;
	o.nombres[1] = nobj;
	o.nnombres[1] = 34;
	o.params = p;
	o.nparams = e.n;
	o.ses = &s;
	o.valor = secreto;
	o.nvalor = SL_TAM_SECRETO;
	rc = ejecutar(t, &o);
	if (rc) {
		sl_vaciar(t, s.handle);
		return rc;
	}
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	x = l2b(&l, &nx);
	if (l.mal || nx > SL_MAX_ATTEST)
		return -EPROTO;
	memcpy(attest, x, nx);
	*nattest = nx;
	if (l16(&l) != ALG_RSASSA || l16(&l) != ALG_SHA256)
		return -EPROTO;
	x = l2b(&l, &nx);
	if (l.mal || nx != 256)
		return -EPROTO;
	memcpy(firma, x, 256);
	return 0;
}

int sl_atestar(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
	       const struct sl_blob *k_pub, const struct sl_blob *k_priv,
	       const struct sl_blob *d_pub, const struct sl_blob *d_priv,
	       const struct sl_blob crea[4], const struct sl_reto *r,
	       const u8 datos[32], struct sl_atestacion *a)
{
	struct sesion sk = { 0 }, sp = { 0 };
	struct orden o;
	struct esc e;
	struct lec l;
	u8 *p = t->tmp, nk[34], nd[34], nek[34], xy[64];
	u32 hk = 0, hd = 0, hek = 0;
	const u8 *x;
	u16 nx;
	int rc;

	rc = sl_primaria(t);
	if (rc)
		return rc;
	rc = cargar(t, k_pub, k_priv, &hk, nk);
	if (!rc)
		rc = cargar(t, d_pub, d_priv, &hd, nd);
	sl_soltar(t);		/* K y D se quedan; la primaria ya no hace falta */
	if (rc)
		goto fin;

	/* 1. ActivateCredential: K (con S) y la EK (con su política). */
	rc = iniciar_sesion(t, SE_HMAC, 1, &sk);
	if (!rc)
		rc = iniciar_sesion(t, SE_POLICY, 0, &sp);
	if (!rc)
		rc = crear_primaria(t, RH_ENDORSEMENT, plantilla_ek, sizeof(plantilla_ek),
				    &hek, xy, nek);
	if (!rc && (!t->ek_ok || distintos(xy, t->ek_xy, 64)))
		rc = SL_E_EK_DISTINTA;
	if (!rc)
		rc = politica_endoso(t, sp.handle);
	if (rc)
		goto fin;
	e = (struct esc){ p, 0, sizeof(t->tmp), 0 };
	e_bytes(&e, r->cred, sizeof(r->cred));
	e_bytes(&e, r->secreto, sizeof(r->secreto));
	o = (struct orden){ .cc = CC_ACTIVATE_CRED, .nh = 2, .auth = AUTH_SESION };
	o.handles[0] = hk;
	o.handles[1] = hek;
	o.nombres[0] = nk;
	o.nnombres[0] = 34;
	o.nombres[1] = nek;
	o.nnombres[1] = 34;
	o.params = p;
	o.nparams = e.n;
	o.ses = &sk;
	o.valor = secreto;
	o.nvalor = SL_TAM_SECRETO;
	o.ses2 = &sp;
	rc = ejecutar(t, &o);
	if (rc)
		goto fin;
	sk.handle = sp.handle = 0;	/* sin continueSession: ya no existen */
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	x = l2b(&l, &nx);
	if (l.mal || nx != 32) {
		rc = -EPROTO;
		goto fin;
	}
	memcpy(a->credencial, x, 32);
	sl_vaciar(t, hek);
	hek = 0;

	/* 2. Cómo se crearon D y K, firmado por K. */
	rc = certificar_creacion(t, secreto, hk, nk, hd, nd, &crea[0], &crea[1], datos,
				 a->attest[0], &a->nattest[0], a->firma[0]);
	if (!rc)
		rc = certificar_creacion(t, secreto, hk, nk, hk, nk, &crea[2], &crea[3], datos,
					 a->attest[1], &a->nattest[1], a->firma[1]);
fin:
	sl_vaciar(t, sk.handle);
	sl_vaciar(t, sp.handle);
	sl_vaciar(t, hek);
	sl_vaciar(t, hd);
	sl_vaciar(t, hk);
	return rc;
}

/*
 * Una atestación de creación: generada por un TPM, con nuestros datos, del
 * objeto `pub` y de los datos de creación `crea`, que dicen que se creó con
 * el PCR de fase en un estado válido.
 */
static int comprobar_creacion(const u8 *attest, u16 nattest, const struct sl_blob *pub,
			      const struct sl_blob *crea, const struct sl_pcrs *fase,
			      const u8 (*validos)[32], int nvalidos, const u8 datos[32])
{
	struct lec l = { attest, nattest, 0, 0 };
	u8 nombre[34], h[32], hv[32];
	const u8 *x;
	u16 nx;
	int i, valido = 0;

	if (sl_nombre_de_publica(pub, nombre) || crea->n < 2)
		return SL_E_ATEST_CLAVES;
	sl_sha256(crea->datos + 2, crea->n - 2u, h);
	if (l32(&l) != TPM_GENERATED || l16(&l) != ST_ATTEST_CREATION)
		return SL_E_ATEST_FIRMA;
	const u8 *extra;
	u16 nextra;

	l2b(&l, &nx);				/* qualifiedSigner */
	extra = l2b(&l, &nextra);		/* extraData */
	l_bytes(&l, 8 + 4 + 4 + 1 + 8);		/* clockInfo, firmwareVersion */
	x = l2b(&l, &nx);			/* objectName: primero, por el motivo */
	if (l.mal || nx != 34 || distintos(x, nombre, 34))
		return SL_E_ATEST_OBJETO;
	if (nextra != 32 || distintos(extra, datos, 32))
		return SL_E_ATEST_DATOS;
	x = l2b(&l, &nx);			/* creationHash */
	if (l.mal || nx != 32 || distintos(x, h, 32))
		return SL_E_ATEST_CREACION;

	/* TPMS_CREATION_DATA: solo el PCR de fase, y en un estado válido. */
	l = (struct lec){ crea->datos + 2, crea->n - 2u, 0, 0 };
	if (l32(&l) != 1 || l16(&l) != ALG_SHA256 || l8(&l) != 3)
		return SL_E_ATEST_CREACION;
	x = l_bytes(&l, 3);
	if (l.mal || memcmp(x, fase->mapa, 3))
		return SL_E_ATEST_CREACION;
	x = l2b(&l, &nx);			/* pcrDigest = H(valor del PCR) */
	if (l.mal || nx != 32)
		return SL_E_ATEST_CREACION;
	for (i = 0; i < nvalidos && !valido; i++) {
		sl_sha256(validos[i], 32, hv);
		valido = !distintos(hv, x, 32);
	}
	return valido ? 0 : SL_E_ATEST_CREACION;
}

int sl_comprobar_atestacion(struct sl_tpm *t, const struct sl_reto *r,
			    const struct sl_blob *k_pub, const struct sl_blob *d_pub,
			    const struct sl_blob *crea_d, const struct sl_blob *crea_k,
			    const struct sl_pcrs *fase, const u8 (*validos)[32],
			    int nvalidos, const u8 datos[32],
			    const struct sl_atestacion *a)
{
	const u32 fijos = OBJ_FIXEDTPM | OBJ_FIXEDPARENT | OBJ_SENSITIVEDATAORIGIN |
			  OBJ_USERWITHAUTH;
	u8 modulo_k[256], modulo_d[256], nombre[34], resumen[32];
	u32 atr_k, atr_d, h = 0;
	u16 pol_k, pol_d;
	int i, rc;

	/* 1. K_B está en el TPM de la EK comprobada: sacó el secreto del reto. */
	if (distintos(a->credencial, r->nonce, 32))
		return SL_E_ATEST_RETO;
	/* 2. Atributos de las claves que crea el módulo, sin política. */
	if (rsa_de_publica(k_pub, &atr_k, &pol_k, modulo_k) ||
	    rsa_de_publica(d_pub, &atr_d, &pol_d, modulo_d) || pol_k || pol_d ||
	    (atr_k & (fijos | OBJ_SIGN | OBJ_DECRYPT | OBJ_ADMINWITHPOLICY)) != (fijos | OBJ_SIGN) ||
	    (atr_d & (fijos | OBJ_SIGN | OBJ_DECRYPT | OBJ_ADMINWITHPOLICY)) != (fijos | OBJ_DECRYPT))
		return SL_E_ATEST_CLAVES;
	/* 3. D_B y K_B se crearon en un arranque aprobado, antes de cerrar la fase:
	 *    solo el módulo pudo crearlas, y su authValue es S. */
	rc = comprobar_creacion(a->attest[0], a->nattest[0], d_pub, crea_d, fase,
				validos, nvalidos, datos) ?:
	     comprobar_creacion(a->attest[1], a->nattest[1], k_pub, crea_k, fase,
				validos, nvalidos, datos);
	if (rc)
		return rc;
	/* 4. Las dos firmas son de K_B. */
	rc = cargar_rsa(t, modulo_k, OBJ_USERWITHAUTH | OBJ_SIGN, ALG_RSASSA, &h, nombre);
	for (i = 0; !rc && i < 2; i++) {
		sl_sha256(a->attest[i], a->nattest[i], resumen);
		rc = verificar(t, h, resumen, a->firma[i], NULL, NULL);
	}
	sl_vaciar(t, h);
	return rc ? SL_E_ATEST_FIRMA : 0;
}

int sl_reenvolver(struct sl_tpm *t, const u8 *clave, size_t nclave,
		  const struct sl_blob *d_destino, const u8 *etiqueta, size_t netiqueta,
		  u8 salida[256])
{
	struct sesion s = { 0 };
	u8 modulo[256], nombre[34], p[64 + 2 + 4 + 64];
	struct esc e = { p, 0, sizeof(p), 0 };
	struct orden o;
	struct lec l;
	const u8 *x;
	u32 atr, h = 0;
	u16 pol, nx;
	int rc;

	if (nclave > 64 || netiqueta > 64 ||
	    rsa_de_publica(d_destino, &atr, &pol, modulo))
		return -EINVAL;
	rc = cargar_rsa(t, modulo, OBJ_USERWITHAUTH | OBJ_DECRYPT, ALG_NULL, &h, nombre);
	/* Sesión con sal solo para cifrar la clave en el bus (no autoriza nada). */
	if (!rc)
		rc = iniciar_sesion(t, SE_HMAC, 1, &s);
	if (rc)
		goto fin;
	e2b(&e, clave, (u16)nclave);
	e16(&e, ALG_OAEP);
	e16(&e, ALG_SHA256);
	e2b(&e, etiqueta, (u16)netiqueta);
	o = (struct orden){ .cc = CC_RSA_ENCRYPT, .nh = 1, .auth = AUTH_SESION,
			    .atributos = SA_DESCIFRAR };
	o.handles[0] = h;
	o.nombres[0] = nombre;
	o.nnombres[0] = 34;
	o.params = p;
	o.nparams = e.n;
	o.ses = &s;
	rc = ejecutar(t, &o);
	sl_borrar(p, sizeof(p));
	if (rc)
		goto fin;
	s.handle = 0;
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	x = l2b(&l, &nx);
	if (l.mal || nx != 256) {
		rc = -EPROTO;
		goto fin;
	}
	memcpy(salida, x, 256);
fin:
	sl_vaciar(t, s.handle);
	sl_vaciar(t, h);
	return rc;
}

int sl_exportar_ek(struct sl_tpm *t, u8 *buf, size_t cap, size_t *n)
{
	u32 indices[SL_MAX_CADENA];
	size_t m;
	int i, k;

	if (nv_leer_todo(t, SL_NV_EK_CERT, buf, cap, n))
		return SL_E_SIN_CERT;
	k = nv_cadena(t, indices);
	for (i = 0; i < k; i++) {
		if (!nv_leer_todo(t, indices[i], buf + *n, cap - *n, &m))
			*n += m;
	}
	return 0;
}

void sl_datos_atestacion_ids(const u8 nonce[32], unsigned int nivel, const char *id,
			     const char *otro, u8 datos[32])
{
	u8 b[32 + 1 + 16 + 16];

	memcpy(b, nonce, 32);
	b[32] = (u8)nivel;
	memcpy(b + 33, id, 16);
	if (otro)
		memcpy(b + 49, otro, 16);
	else
		memset(b + 49, 0, 16);
	sl_sha256(b, sizeof(b), datos);
}

void sl_datos_atestacion(const u8 nonce[32], unsigned int nivel,
			 const struct sl_blob *d_pub, const struct sl_blob *d_pub_otro,
			 u8 datos[32])
{
	char id[17] = "", otro[17] = "";

	sl_id_dispositivo(d_pub, id);
	if (d_pub_otro)
		sl_id_dispositivo(d_pub_otro, otro);
	sl_datos_atestacion_ids(nonce, nivel, id, d_pub_otro ? otro : NULL, datos);
}

int sl_estados_aprobados(struct sl_tpm *t, const struct sl_autoridad *a,
			 const u8 *apr, size_t n, u8 (*validos)[32], int max)
{
	struct sl_aprobacion ap;
	u8 resumen[32];
	size_t p;
	int k = 0;

	for (p = 0; p + SL_TAM_APROBACION <= n && k < max; p += SL_TAM_APROBACION) {
		if (sl_leer_aprobacion(apr + p, SL_TAM_APROBACION, &ap))
			continue;
		sl_mensaje_aprobacion(&ap, resumen);
		if (!firma_de_autoridad(t, a, resumen, ap.firma))
			memcpy(validos[k++], ap.pcr, 32);
	}
	return k;
}

/* -- Operaciones de propiedad (SPEC 13.3 y 13.4) ----------------------------- */
static void etiqueta_prestamo(const u8 *reglas, size_t n, const u8 serie[8],
			      const u8 duracion[8], u8 etiqueta[33]);
static struct sl_estado *estado_de(struct sl_tpm *t)
{
	/* t->certs ya no hace falta cuando se usa el estado: la EK se comprueba
	 * al principio (sl_primaria) y luego solo se compara. */
	return (struct sl_estado *)t->certs;
}

int sl_copiar_para(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		   const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		   const u8 *licencia, size_t nlicencia, const u8 *reglas, size_t nreglas,
		   const struct sl_blob *d_pub_b, const u8 nombre_k_b[34], u8 nivel_b,
		   u8 copia[SL_TAM_COPIA])
{
	struct sl_estado *e = estado_de(t);
	u8 compra[16], serie[8], id_b[8], et[SL_TAM_ETIQUETA], et_c[33], clave[64];
	size_t nclave = 0;
	int rc;

	if (nlicencia != 256 || sl_id_binario(d_pub_b, id_b))
		return -EINVAL;
	sl_id_compra(licencia, nlicencia, compra);
	rc = sl_primaria(t);		/* comprueba la EK antes de usar t->certs */
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (rc)
		return rc;
	/* Una compra que esta llave ya no tiene (la vendió) no se copia. */
	if (sl_estado_liberada(e, compra))
		return SL_E_LIBERADA;
	rc = sl_aleatorio(serie, 8) ?: sl_estado_emparejar(e, id_b, nombre_k_b, nivel_b) ?:
	     sl_estado_anotar_copia(e, compra, serie, id_b);
	if (rc)
		return rc;
	sl_etiqueta_reglas(reglas, nreglas, et);
	sl_etiqueta_copia(reglas, nreglas, serie, et_c);
	rc = sl_desenvolver(t, secreto, d_pub, d_priv, licencia, nlicencia, et, sizeof(et),
			    clave, sizeof(clave), &nclave);
	if (!rc)
		rc = sl_reenvolver(t, clave, nclave, d_pub_b, et_c, sizeof(et_c), copia);
	sl_borrar(clave, sizeof(clave));
	/* Solo se apunta si la copia salió bien. */
	if (!rc)
		rc = sl_estado_escribir(t, secreto, e);
	if (rc)
		return rc;
	memcpy(copia + 256, serie, 8);
	memcpy(copia + 264, compra, 16);
	return 0;
}

int sl_abrir_licencia(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		      const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		      const u8 *licencia, size_t nlicencia, const u8 *reglas, size_t nreglas,
		      u8 *clave, size_t cap, size_t *nclave)
{
	struct sl_estado *e = estado_de(t);
	u8 et[SL_TAM_ETIQUETA], compra[16];
	int rc;

	if (nlicencia != 256 && nlicencia != SL_TAM_COPIA && nlicencia != SL_TAM_PRESTAMO)
		return -EINVAL;
	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (rc)
		return rc;
	if (nlicencia == SL_TAM_PRESTAMO) {
		/* Un préstamo: la primera vez se apunta hasta cuándo vale, con el
		 * reloj de este TPM; las siguientes se comprueba. */
		struct sl_prestamo *x;
		u64 ahora, visto, caduca, dur = 0;
		u32 reset, restart;
		int i, seguro;

		if (sl_estado_liberada(e, licencia + 256))
			return SL_E_LIBERADA;
		for (i = 0; i < 8; i++)
			dur = dur << 8 | licencia[SL_TAM_COPIA + i];
		rc = sl_reloj(t, &ahora, &reset, &restart, &seguro);
		if (rc)
			return rc;
		for (i = 0; i < e->nrecibidos; i++)
			if (!memcmp(e->recibidos[i].serie, licencia + 256, 8))
				break;
		x = &e->recibidos[i];
		if (i == e->nrecibidos) {
			if (e->nrecibidos >= SL_MAX_PRESTAMOS)
				return SL_E_LLENO;
			memcpy(x->compra, licencia + 264, 16);
			memcpy(x->serie, licencia + 256, 8);
			a_be64(x->caduca, ahora + dur);
			a_be64(x->visto, ahora);
			p32(x->reset, reset);
			p32(x->restart, restart);
			e->nrecibidos++;
		}
		/* Un arranque nuevo en el que el reloj puede haber vuelto atrás
		 * (safe = NO) gasta una hora; el tiempo visto no vuelve atrás. */
		if (g32(x->reset) != reset || g32(x->restart) != restart) {
			if (!seguro && x->castigos < 255)
				x->castigos++;
			p32(x->reset, reset);
			p32(x->restart, restart);
		}
		visto = (u64)g32(x->visto) << 32 | g32(x->visto + 4);
		if (ahora > visto) {
			a_be64(x->visto, ahora);
			visto = ahora;
		}
		caduca = (u64)g32(x->caduca) << 32 | g32(x->caduca + 4);
		rc = sl_estado_escribir(t, secreto, e);
		if (rc)
			return rc;
		if (visto + (u64)x->castigos * SL_CASTIGO_REINICIO >= caduca)
			return SL_E_CADUCADO;
		etiqueta_prestamo(reglas, nreglas, licencia + 256, licencia + SL_TAM_COPIA, et);
	} else if (nlicencia == SL_TAM_COPIA) {
		/* Una copia: con su serie en la etiqueta, y si no se liberó aquí. */
		if (sl_estado_liberada(e, licencia + 256))
			return SL_E_LIBERADA;
		sl_etiqueta_copia(reglas, nreglas, licencia + 256, et);
	} else {
		sl_id_compra(licencia, nlicencia, compra);
		if (sl_estado_liberada(e, compra))
			return SL_E_LIBERADA;
		sl_etiqueta_reglas(reglas, nreglas, et);
	}
	return sl_desenvolver(t, secreto, d_pub, d_priv, licencia, 256, et, sizeof(et),
			      clave, cap, nclave);
}

int sl_liberar_copia(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		     const struct sl_blob *d_pub, const u8 copia[SL_TAM_COPIA],
		     u8 recibo[SL_TAM_RECIBO])
{
	struct sl_estado *e = estado_de(t);
	u8 id[8];
	int rc, i;

	if (sl_id_binario(d_pub, id))
		return -EINVAL;
	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	/* Si es un préstamo recibido, deja de estar en la lista de préstamos. */
	for (i = 0; !rc && i < e->nrecibidos; i++)
		if (!memcmp(e->recibidos[i].serie, copia + 256, 8)) {
			e->recibidos[i] = e->recibidos[--e->nrecibidos];
			memset(&e->recibidos[e->nrecibidos], 0, sizeof(e->recibidos[0]));
			break;
		}
	/* Primero se anota (ya no se abre más) y después se firma el recibo. */
	if (!rc)
		rc = sl_estado_liberar(e, copia + 256);
	if (!rc)
		rc = sl_estado_escribir(t, secreto, e);
	if (!rc)
		rc = sl_firmar_recibo(t, secreto, k_pub, k_priv, copia + 264, copia + 256, id,
				      recibo);
	return rc;
}

int sl_desemparejar(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		    const struct sl_blob *d_pub_b, const struct sl_blob *k_pub_b,
		    const u8 *recibos, size_t nrecibos, int sin_recibo)
{
	struct sl_estado *e = estado_de(t);
	struct sl_emparejado *x;
	u8 id[8];
	size_t p;
	int rc;

	if (sl_id_binario(d_pub_b, id))
		return -EINVAL;
	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (rc)
		return rc;
	x = sl_estado_buscar(e, id);
	if (!x)
		return SL_E_RECIBO;
	for (p = 0; p + SL_TAM_RECIBO <= nrecibos; p += SL_TAM_RECIBO) {
		const u8 *r = recibos + p;

		/* Cada recibo: de ese dispositivo, firmado por su K, y de una copia
		 * que esta llave le dio. */
		if (memcmp(r + 28, id, 8))
			return SL_E_RECIBO;
		rc = sl_verificar_recibo(t, k_pub_b, x->nombre_k, r) ?:
		     sl_estado_quitar_copia(e, r + 20, id);
		if (rc)
			return rc;
	}
	rc = sl_estado_desemparejar(e, id, sin_recibo);
	if (!rc)
		rc = sl_estado_escribir(t, secreto, e);
	return rc;
}

/* -- Préstamo y venta (SPEC 13.5) ---------------------------------------------- */
int sl_reloj(struct sl_tpm *t, u64 *ms, u32 *reset, u32 *restart, int *seguro)
{
	struct orden o = { .cc = CC_READ_CLOCK, .auth = AUTH_SESION, .atributos = SA_AUDITAR };
	struct sesion ses;
	struct lec l;
	int rc;

	rc = sesion_para_leer(t, &ses);
	if (rc)
		return rc;
	o.ses = &ses;
	rc = ejecutar(t, &o);
	if (rc) {
		sl_vaciar(t, ses.handle);
		return rc;
	}
	/* TPMS_TIME_INFO: time (u64) y clockInfo.clock (u64): el que no vuelve atrás. */
	l = (struct lec){ o.rparams, o.nrparams, 0, 0 };
	l32(&l);
	l32(&l);
	*ms = (u64)l32(&l) << 32;
	*ms |= l32(&l);
	*reset = l32(&l);
	*restart = l32(&l);
	*seguro = l8(&l);
	return l.mal ? -EPROTO : 0;
}

/* Etiqueta de un préstamo: la de las reglas, su serie y su duración. */
static void etiqueta_prestamo(const u8 *reglas, size_t n, const u8 serie[8],
			      const u8 duracion[8], u8 etiqueta[33])
{
	u8 sd[16];

	memcpy(sd, serie, 8);
	memcpy(sd + 8, duracion, 8);
	/* H(reglas || serie || duración): misma forma que la de una copia. */
	{
		static const char hex[] = "0123456789abcdef";
		u8 b[64 + 16], h[32];
		int i;

		if (n > 64)
			n = 64;
		memcpy(b, reglas, n);
		memcpy(b + n, sd, 16);
		sl_sha256(b, n + 16, h);
		for (i = 0; i < 16; i++) {
			etiqueta[2 * i] = (u8)hex[h[i] >> 4];
			etiqueta[2 * i + 1] = (u8)hex[h[i] & 15];
		}
		etiqueta[32] = 0;
	}
}

int sl_transferir(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		  const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		  const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		  const u8 *licencia, size_t nlicencia, const u8 *reglas, size_t nreglas,
		  const struct sl_blob *d_pub_r, int tipo, u64 duracion_ms,
		  u8 *salida, size_t *nsalida, u8 registro[SL_TAM_REGISTRO])
{
	struct sl_estado *e = estado_de(t);
	u8 compra[16], serie[8], id_r[8], dur[8], et[SL_TAM_ETIQUETA], et_r[33], clave[64];
	size_t nclave = 0;
	u64 c;
	int rc, i;

	if (nlicencia != 256)
		return SL_E_PRESTADA;	/* solo se transfiere una original */
	if ((tipo != SL_VENTA && tipo != SL_PRESTAMO) || sl_id_binario(d_pub_r, id_r))
		return -EINVAL;
	sl_id_compra(licencia, nlicencia, compra);
	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (rc)
		return rc;
	if (sl_estado_liberada(e, compra))
		return SL_E_LIBERADA;
	/* Ninguna copia suya fuera: si no, seguiría sonando en otro sitio. */
	for (i = 0; i < e->ncopias; i++)
		if (!memcmp(e->copias[i].compra, compra, 16))
			return SL_E_COPIAS;
	rc = sl_aleatorio(serie, 8);
	if (!rc && tipo == SL_PRESTAMO) {
		if (e->nprestados >= SL_MAX_PRESTAMOS)
			return SL_E_LLENO;
		memcpy(e->prestados[e->nprestados].compra, compra, 16);
		memcpy(e->prestados[e->nprestados].serie, serie, 8);
		memcpy(e->prestados[e->nprestados].dispositivo, id_r, 8);
		e->nprestados++;
	}
	/* Su original deja de abrirse aquí (en un préstamo, hasta que vuelva). */
	if (!rc)
		rc = sl_estado_liberar(e, compra);
	if (rc)
		return rc;
	c = (u64)g32(e->contador) << 32 | g32(e->contador + 4);
	a_be64(e->contador, c + 1);
	a_be64(dur, duracion_ms);
	sl_etiqueta_reglas(reglas, nreglas, et);
	if (tipo == SL_VENTA)
		memcpy(et_r, et, sizeof(et_r));	/* para el otro, es su original */
	else
		etiqueta_prestamo(reglas, nreglas, serie, dur, et_r);
	rc = sl_desenvolver(t, secreto, d_pub, d_priv, licencia, nlicencia, et, sizeof(et),
			    clave, sizeof(clave), &nclave);
	if (!rc)
		rc = sl_reenvolver(t, clave, nclave, d_pub_r, et_r, sizeof(et_r), salida);
	sl_borrar(clave, sizeof(clave));
	if (!rc)
		rc = sl_estado_escribir(t, secreto, e);
	if (rc)
		return rc;
	if (tipo == SL_VENTA) {
		*nsalida = 256;
	} else {
		memcpy(salida + 256, serie, 8);
		memcpy(salida + 264, compra, 16);
		memcpy(salida + SL_TAM_COPIA, dur, 8);
		*nsalida = SL_TAM_PRESTAMO;
	}
	/* El registro para la tienda, firmado por K. */
	{
		u8 id_l[8], m[20 + 52], resumen[32], nombre_k[34];
		u32 hk = 0;

		memset(registro, 0, SL_TAM_REGISTRO);
		memcpy(registro, "SGT1", 4);
		memcpy(registro + 4, compra, 16);
		if (sl_id_binario(d_pub, id_l))
			return -EINVAL;
		memcpy(registro + 20, id_l, 8);
		memcpy(registro + 28, id_r, 8);
		a_be64(registro + 36, c + 1);
		registro[44] = (u8)tipo;
		memcpy(registro + 48, dur, 8);
		memcpy(m, "signet-transferencia", 20);
		memcpy(m + 20, registro + 4, 52);
		sl_sha256(m, sizeof(m), resumen);
		rc = sl_primaria(t);
		if (!rc)
			rc = cargar(t, k_pub, k_priv, &hk, nombre_k);
		sl_soltar(t);
		if (!rc)
			rc = firmar_k(t, hk, nombre_k, secreto, resumen, registro + 56);
		sl_vaciar(t, hk);
	}
	return rc;
}

int sl_recoger(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
	       const struct sl_blob *d_pub_b, const struct sl_blob *k_pub_b,
	       const u8 *recibos, size_t nrecibos)
{
	struct sl_estado *e = estado_de(t);
	struct sl_emparejado *x;
	u8 id[8], nombre_k[34];
	size_t p;
	int rc, i, k;

	if (sl_id_binario(d_pub_b, id) || sl_nombre_de_publica(k_pub_b, nombre_k))
		return -EINVAL;
	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (rc)
		return rc;
	x = sl_estado_buscar(e, id);
	for (p = 0; p + SL_TAM_RECIBO <= nrecibos; p += SL_TAM_RECIBO) {
		const u8 *r = recibos + p;

		if (memcmp(r + 28, id, 8))
			return SL_E_RECIBO;
		/* ¿Un préstamo que vuelve? Su K no está en la tabla (es de otro
		 * dueño): vale la que manda, con la firma comprobada. */
		for (k = 0; k < e->nprestados; k++)
			if (!memcmp(e->prestados[k].serie, r + 20, 8) &&
			    !memcmp(e->prestados[k].dispositivo, id, 8))
				break;
		if (k < e->nprestados) {
			rc = sl_verificar_recibo(t, k_pub_b, nombre_k, r);
			if (rc)
				return rc;
			/* El original vuelve a abrirse aquí. */
			for (i = 0; i < e->nliberadas; i++)
				if (!memcmp(e->liberadas[i], e->prestados[k].compra, 8)) {
					memcpy(e->liberadas[i], e->liberadas[--e->nliberadas], 8);
					memset(e->liberadas[e->nliberadas], 0, 8);
					break;
				}
			e->prestados[k] = e->prestados[--e->nprestados];
			memset(&e->prestados[e->nprestados], 0, sizeof(e->prestados[0]));
			continue;
		}
		if (!x)
			return SL_E_RECIBO;
		rc = sl_verificar_recibo(t, k_pub_b, x->nombre_k, r) ?:
		     sl_estado_quitar_copia(e, r + 20, id);
		if (rc)
			return rc;
	}
	return sl_estado_escribir(t, secreto, e);
}

/* -- PIN del dueño (SPEC 13.1) ------------------------------------------------- */
static void hash_pin(const u8 secreto[32], const u8 *pin, size_t n, u8 h[32])
{
	u8 b[10 + SL_MAX_PIN];

	memcpy(b, "signet-pin", 10);
	memcpy(b + 10, pin, n);
	sl_hmac_sha256(secreto, SL_TAM_SECRETO, b, 10 + n, h);
	sl_borrar(b, sizeof(b));
}

static u64 be64(const u8 *b)
{
	return (u64)g32(b) << 32 | g32(b + 4);
}

/* Comprueba el PIN contra el estado ya leído, y apunta el fallo o el acierto. */
static int pin_comprobar_en(struct sl_tpm *t, const u8 secreto[32], struct sl_estado *e,
			    const u8 *pin, size_t npin)
{
	u64 ahora, visto;
	u32 reset, restart;
	int seguro, rc;
	u8 h[32];

	if (!e->pin_puesto)
		return 0;
	if (npin > SL_MAX_PIN)
		return SL_E_PIN;
	rc = sl_reloj(t, &ahora, &reset, &restart, &seguro);
	if (rc)
		return rc;
	/*
	 * El reloj del TPM puede volver atrás (tras un corte, o en un TPM que lo
	 * reinicia al arrancar): entonces la espera que quedaba se cuenta desde el
	 * valor nuevo. Volver atrás no la acorta, y tampoco la hace eterna.
	 */
	visto = be64(e->pin_visto);
	if (ahora < visto) {
		u64 hasta = be64(e->bloqueado_hasta);

		if (hasta > visto)
			a_be64(e->bloqueado_hasta, ahora + (hasta - visto));
		else
			a_be64(e->bloqueado_hasta, 0);
	}
	visto = ahora;
	a_be64(e->pin_visto, visto);
	if (e->fallos >= SL_FALLOS_PIN && visto < be64(e->bloqueado_hasta)) {
		rc = sl_estado_escribir(t, secreto, e);
		return rc ?: SL_E_BLOQUEO;
	}
	hash_pin(secreto, pin, npin, h);
	if (distintos(h, e->pin, 32)) {
		if (e->fallos < 30)
			e->fallos++;
		if (e->fallos >= SL_FALLOS_PIN)
			a_be64(e->bloqueado_hasta,
			       visto + (60000ull << (e->fallos - SL_FALLOS_PIN)));
		rc = sl_estado_escribir(t, secreto, e);
		return rc ?: SL_E_PIN;
	}
	if (e->fallos) {
		e->fallos = 0;
		rc = sl_estado_escribir(t, secreto, e);
		if (rc)
			return rc;
	}
	return 0;
}

int sl_pin_comprobar(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const u8 *pin, size_t npin)
{
	struct sl_estado *e = estado_de(t);
	int rc;

	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	return rc ?: pin_comprobar_en(t, secreto, e, pin, npin);
}

int sl_pin_puesto(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO])
{
	struct sl_estado *e = estado_de(t);
	int rc;

	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	return rc ? rc : e->pin_puesto;
}

int sl_pin_poner(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		 const u8 *nuevo, size_t nnuevo, const u8 *viejo, size_t nviejo)
{
	struct sl_estado *e = estado_de(t);
	int rc;

	if (nnuevo < 4 || nnuevo > SL_MAX_PIN)
		return -EINVAL;
	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (!rc)
		rc = pin_comprobar_en(t, secreto, e, viejo, nviejo);
	if (rc)
		return rc;
	hash_pin(secreto, nuevo, nnuevo, e->pin);
	e->pin_puesto = 1;
	e->fallos = 0;
	return sl_estado_escribir(t, secreto, e);
}

/* -- Lista de revocaciones de la tienda (SPEC 13.6) ------------------------------ */
static u32 be32_de(const u8 *p)
{
	return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3];
}

int sl_leer_lista(const u8 *b, size_t n, struct sl_lista *l)
{
	u8 h[19 + 32];
	u32 i;

	if (n < SL_TAM_LISTA(0) || memcmp(b, "SGL1", 4))
		return SL_E_LISTA;
	l->version = be32_de(b + 4);
	l->n = be32_de(b + 8);
	if (l->n > SL_MAX_REVOCADOS || n != SL_TAM_LISTA(l->n))
		return SL_E_LISTA;
	l->ids = b + 12;
	for (i = 1; i < l->n; i++)		/* en orden y sin repetir */
		if (memcmp(l->ids + 8 * (i - 1), l->ids + 8 * i, 8) >= 0)
			return SL_E_LISTA;
	l->firma = b + 12 + 8 * (size_t)l->n;
	memcpy(h, "signet-revocaciones", 19);
	sl_sha256(b + 4, 8 + 8 * (size_t)l->n, h + 19);
	sl_sha256(h, sizeof(h), l->resumen);
	return 0;
}

int sl_lista_tiene(const struct sl_lista *l, const u8 id[8])
{
	u32 a = 0, b = l->n;

	while (a < b) {				/* búsqueda binaria */
		u32 m = a + (b - a) / 2;
		int c = memcmp(l->ids + 8 * (size_t)m, id, 8);

		if (!c)
			return 1;
		if (c < 0)
			a = m + 1;
		else
			b = m;
	}
	return 0;
}

static u32 lista_vista(const struct sl_estado *e)
{
	return be32_de(e->lista);
}

int sl_aceptar_lista(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const struct sl_autoridad *tienda, const struct sl_lista *l)
{
	struct sl_estado *e = estado_de(t);
	int rc;

	if (firma_de_autoridad(t, tienda, l->resumen, l->firma))
		return SL_E_LISTA;
	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (rc)
		return rc;
	if (l->version < lista_vista(e))
		return SL_E_LISTA_VIEJA;
	if (l->version == lista_vista(e))
		return 0;
	e->lista[0] = l->version >> 24;
	e->lista[1] = (l->version >> 16) & 0xff;
	e->lista[2] = (l->version >> 8) & 0xff;
	e->lista[3] = l->version & 0xff;
	return sl_estado_escribir(t, secreto, e);
}

int sl_comprobar_revocaciones(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
			      const struct sl_lista *l, const u8 propio[8],
			      const u8 *otro)
{
	struct sl_estado *e = estado_de(t);
	int rc;

	rc = sl_primaria(t);
	sl_soltar(t);
	if (!rc)
		rc = sl_estado_leer(t, secreto, e);
	if (rc)
		return rc;
	if (!l)
		return lista_vista(e) ? SL_E_SIN_LISTA : 0;
	if (l->version < lista_vista(e))
		return SL_E_LISTA_VIEJA;
	if (sl_lista_tiene(l, propio))
		return SL_E_REVOCADO;
	if (otro && sl_lista_tiene(l, otro))
		return SL_E_OTRO_REVOCADO;
	return 0;
}

u32 sl_reglas_lista(const u8 *reglas, size_t n)
{
	return n >= 24 ? be32_de(reglas + 20) : 0;
}
