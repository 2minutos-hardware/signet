// SPDX-License-Identifier: GPL-2.0
/*
 * Codificador SBC. Véase signet_sbc.h y la especificación A2DP, apéndice B:
 * análisis polifásico, factores de escala, estéreo conjunto por subbanda,
 * asignación de bits por sonoridad, cuantificación y empaquetado con CRC-8.
 */
#include "signet_sbc.h"
#include "signet_sbc_tablas.h"

#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef ENOSPC
#define ENOSPC 28
#endif

#define F	12		/* bits fraccionarios de las subbandas */
#define SB	SL_SBC_SUBBANDAS
#define BL	SL_SBC_BLOQUES

int sl_sbc_iniciar(struct sl_sbc *e, u32 frecuencia, unsigned int canales, u8 bitpool)
{
	memset(e, 0, sizeof(*e));
	switch (frecuencia) {
	case 16000: e->frec = 0; break;
	case 32000: e->frec = 1; break;
	case 44100: e->frec = 2; break;
	case 48000: e->frec = 3; break;
	default: return -EINVAL;
	}
	/* El bitpool, como mucho 16 * subbandas por canal (A2DP, 12.5.6). */
	if ((canales != 1 && canales != 2) || bitpool < 2 || bitpool > 16 * SB * canales ||
	    bitpool > 250)
		return -EINVAL;
	e->canales = (u8)canales;
	e->bitpool = bitpool;
	return 0;
}

size_t sl_sbc_tam_trama(const struct sl_sbc *e)
{
	if (e->canales == 1)
		return 4 + (4 * SB) / 8 + (BL * e->bitpool + 7) / 8;
	return 4 + (4 * SB * 2) / 8 + (SB + BL * e->bitpool + 7) / 8;	/* conjunto */
}

/* Análisis de un bloque: 8 muestras nuevas de un canal -> 8 subbandas (Q12). */
static void analizar(s32 *x, const s16 *pcm, unsigned int paso, s32 *s)
{
	s64 y[16];
	int i, j, k;

	for (i = 79; i >= 8; i--)
		x[i] = x[i - 8];
	for (i = 7; i >= 0; i--)		/* x[0], la más reciente */
		x[i] = pcm[(7 - i) * paso];
	for (i = 0; i < 16; i++) {
		s64 a = 0;

		for (j = 0; j < 5; j++)
			a += (s64)sl_sbc_proto8[i + 16 * j] * x[i + 16 * j];	/* Q31 */
		y[i] = a >> (31 - F);
	}
	for (k = 0; k < SB; k++) {
		s64 a = 0;

		for (i = 0; i < 16; i++)
			a += (s64)sl_sbc_cos8[k][i] * y[i];			/* Q24 */
		s[k] = (s32)(a >> 24);
	}
}

/* El menor factor de escala con |s| < 2^(fe + 1) en todos los bloques. */
static u8 factor(const s32 *s, unsigned int paso)
{
	u32 m = 0;
	u8 fe = 0;
	int b;

	for (b = 0; b < BL; b++) {
		s32 v = s[b * paso];
		u32 a = v < 0 ? (u32)-(s64)v : (u32)v;

		if (a > m)
			m = a;
	}
	while (fe < 15 && m >= (1u << (fe + 1 + F)))
		fe++;
	return fe;
}

/* Asignación de bits por sonoridad (A2DP, apéndice B), para 1 o 2 canales a la vez. */
static void asignar(const struct sl_sbc *e, const u8 fe[2][SB], u8 bits[2][SB])
{
	int necesita[2][SB], max = 0, cuenta = 0, rebanada, porcion = 0;
	int c, sb, nc = e->canales, pool = e->bitpool;

	for (c = 0; c < nc; c++) {
		for (sb = 0; sb < SB; sb++) {
			int n;

			if (!fe[c][sb]) {
				n = -5;
			} else {
				int sonoridad = fe[c][sb] - sl_sbc_offset8[e->frec][sb];

				n = sonoridad > 0 ? sonoridad / 2 : sonoridad;
			}
			necesita[c][sb] = n;
			if (n > max)
				max = n;
		}
	}
	rebanada = max + 1;
	do {
		rebanada--;
		cuenta += porcion;
		porcion = 0;
		for (c = 0; c < nc; c++)
			for (sb = 0; sb < SB; sb++) {
				if (necesita[c][sb] > rebanada + 1 && necesita[c][sb] < rebanada + 16)
					porcion++;
				else if (necesita[c][sb] == rebanada + 1)
					porcion += 2;
			}
	} while (cuenta + porcion < pool);
	if (cuenta + porcion == pool) {
		cuenta += porcion;
		rebanada--;
	}
	for (c = 0; c < nc; c++)
		for (sb = 0; sb < SB; sb++) {
			int n = necesita[c][sb] - rebanada;

			bits[c][sb] = necesita[c][sb] < rebanada + 2 ? 0 : (u8)(n > 16 ? 16 : n);
		}
	/* Lo que sobra, por subbandas y alternando canales. */
	c = 0;
	sb = 0;
	while (cuenta < pool && sb < SB) {
		if (bits[c][sb] >= 2 && bits[c][sb] < 16) {
			bits[c][sb]++;
			cuenta++;
		} else if (necesita[c][sb] == rebanada + 1 && pool > cuenta + 1) {
			bits[c][sb] = 2;
			cuenta += 2;
		}
		if (c == nc - 1) {
			c = 0;
			sb++;
		} else {
			c++;
		}
	}
	c = 0;
	sb = 0;
	while (cuenta < pool && sb < SB) {
		if (bits[c][sb] < 16) {
			bits[c][sb]++;
			cuenta++;
		}
		if (c == nc - 1) {
			c = 0;
			sb++;
		} else {
			c++;
		}
	}
}

struct escritor {
	u8 *b;
	size_t n;		/* en bits */
	u8 crc;
	size_t hasta_crc;	/* los bits hasta aquí entran en el CRC */
};

static void poner(struct escritor *w, u32 v, unsigned int k)
{
	while (k--) {
		u8 bit = (v >> k) & 1;

		if (bit)
			w->b[w->n >> 3] |= 0x80 >> (w->n & 7);
		if (w->n >= 8 && w->n < w->hasta_crc && (w->n < 24 || w->n >= 32)) {
			/* CRC-8 (x^8 + x^4 + x^3 + x^2 + 1) de la cabecera sin la
			 * sincronía ni el propio CRC, la unión y los factores */
			u8 c = (u8)((w->crc >> 7) ^ bit);

			w->crc = (u8)(w->crc << 1);
			if (c)
				w->crc ^= 0x1d;
		}
		w->n++;
	}
}

int sl_sbc_trama(struct sl_sbc *e, const s16 *pcm, u8 *salida, size_t cap)
{
	unsigned int nc = e->canales;
	u8 fe[2][SB], bits[2][SB], union_sb = 0;
	struct escritor w;
	size_t tam = sl_sbc_tam_trama(e);
	int c, b, sb;

	if (cap < tam)
		return -ENOSPC;
	for (b = 0; b < BL; b++)
		for (c = 0; c < (int)nc; c++)
			analizar(e->x[c], pcm + (size_t)b * SB * nc + c, nc, e->s[c][b]);
	for (c = 0; c < (int)nc; c++)
		for (sb = 0; sb < SB; sb++)
			fe[c][sb] = factor(&e->s[c][0][sb], SB);

	/* Estéreo conjunto: en cada subbanda (menos la última), medio y lado si
	 * así hacen falta factores menores. */
	if (nc == 2) {
		for (sb = 0; sb < SB - 1; sb++) {
			s32 m[BL], l[BL];
			u8 fm, fl;

			for (b = 0; b < BL; b++) {
				m[b] = (s32)(((s64)e->s[0][b][sb] + e->s[1][b][sb]) >> 1);
				l[b] = (s32)(((s64)e->s[0][b][sb] - e->s[1][b][sb]) >> 1);
			}
			fm = factor(m, 1);
			fl = factor(l, 1);
			if (fm + fl < fe[0][sb] + fe[1][sb]) {
				union_sb |= (u8)(0x80 >> sb);
				fe[0][sb] = fm;
				fe[1][sb] = fl;
				for (b = 0; b < BL; b++) {
					e->s[0][b][sb] = m[b];
					e->s[1][b][sb] = l[b];
				}
			}
		}
	}
	asignar(e, (const u8 (*)[SB])fe, bits);

	memset(salida, 0, tam);
	w.b = salida;
	w.n = 0;
	w.crc = 0x0f;
	w.hasta_crc = 32 + (nc == 2 ? SB : 0) + 4 * SB * nc;
	poner(&w, 0x9c, 8);					/* sincronía */
	poner(&w, e->frec, 2);
	poner(&w, 3, 2);					/* 16 bloques */
	poner(&w, nc == 2 ? 3 : 0, 2);				/* conjunto o mono */
	poner(&w, 0, 1);					/* sonoridad */
	poner(&w, 1, 1);					/* 8 subbandas */
	poner(&w, e->bitpool, 8);
	poner(&w, 0, 8);					/* CRC: después */
	if (nc == 2)
		poner(&w, union_sb, SB);
	for (c = 0; c < (int)nc; c++)
		for (sb = 0; sb < SB; sb++)
			poner(&w, fe[c][sb], 4);
	salida[3] = w.crc;
	for (b = 0; b < BL; b++)
		for (c = 0; c < (int)nc; c++)
			for (sb = 0; sb < SB; sb++) {
				u32 niveles = (1u << bits[c][sb]) - 1;
				s64 q;

				if (!bits[c][sb])
					continue;
				/* floor((s / 2^(fe+1) + 1) * niveles / 2) */
				q = (((s64)e->s[c][b][sb] + (1ll << (fe[c][sb] + 1 + F))) * niveles) >>
				    (fe[c][sb] + 2 + F);
				if (q < 0)
					q = 0;
				if (q > niveles)
					q = niveles;
				poner(&w, (u32)q, bits[c][sb]);
			}
	return (int)tam;
}

/* -- Paquetes A2DP ----------------------------------------------------------- */
#define CAB_RTP		12

int sl_a2dp_iniciar(struct sl_a2dp *a, u32 frecuencia, unsigned int canales, u8 bitpool,
		    u16 mtu)
{
	size_t trama;
	int rc;

	memset(a, 0, sizeof(*a));
	rc = sl_sbc_iniciar(&a->sbc, frecuencia, canales, bitpool);
	if (rc)
		return rc;
	trama = sl_sbc_tam_trama(&a->sbc);
	if (mtu > SL_A2DP_MAX_PAQUETE)
		mtu = SL_A2DP_MAX_PAQUETE;
	if (mtu < CAB_RTP + 1 + trama)
		return -EINVAL;
	a->mtu = mtu;
	a->por_paquete = (unsigned int)((mtu - CAB_RTP - 1) / trama);
	if (a->por_paquete > 15)
		a->por_paquete = 15;
	return 0;
}

static void cabecera(struct sl_a2dp *a)
{
	u8 *p = a->paquete;

	p[0] = 0x80;				/* versión 2 */
	p[1] = 96;				/* tipo de carga dinámico */
	p[2] = a->secuencia >> 8;
	p[3] = a->secuencia & 0xff;
	p[4] = a->tiempo >> 24;
	p[5] = (a->tiempo >> 16) & 0xff;
	p[6] = (a->tiempo >> 8) & 0xff;
	p[7] = a->tiempo & 0xff;
	p[8] = p[9] = p[10] = 0;		/* SSRC = 1 */
	p[11] = 1;
	a->npaquete = CAB_RTP + 1;
}

static int cerrar_paquete(struct sl_a2dp *a, sl_a2dp_enviar enviar, void *ctx)
{
	int rc;

	if (!a->en_paquete)
		return 0;
	a->paquete[CAB_RTP] = (u8)a->en_paquete;	/* F, S, L = 0; tramas */
	rc = enviar(ctx, a->paquete, a->npaquete);
	a->secuencia++;
	a->tiempo += a->en_paquete * SL_SBC_MUESTRAS;
	a->en_paquete = 0;
	return rc;
}

static int una_trama(struct sl_a2dp *a, sl_a2dp_enviar enviar, void *ctx)
{
	int n;

	if (!a->en_paquete)
		cabecera(a);
	n = sl_sbc_trama(&a->sbc, a->pcm, a->paquete + a->npaquete,
			 sizeof(a->paquete) - a->npaquete);
	if (n < 0)
		return n;
	a->npaquete += (size_t)n;
	a->en_paquete++;
	a->pendientes = 0;
	return a->en_paquete == a->por_paquete ? cerrar_paquete(a, enviar, ctx) : 0;
}

int sl_a2dp_meter(struct sl_a2dp *a, const s16 *pcm, size_t muestras,
		  sl_a2dp_enviar enviar, void *ctx)
{
	unsigned int nc = a->sbc.canales;
	int rc;

	while (muestras) {
		size_t k = SL_SBC_MUESTRAS - a->pendientes;

		if (k > muestras)
			k = muestras;
		memcpy(a->pcm + (size_t)a->pendientes * nc, pcm, k * nc * sizeof(s16));
		a->pendientes += (unsigned int)k;
		pcm += k * nc;
		muestras -= k;
		if (a->pendientes == SL_SBC_MUESTRAS) {
			rc = una_trama(a, enviar, ctx);
			if (rc)
				return rc;
		}
	}
	return 0;
}

int sl_a2dp_terminar(struct sl_a2dp *a, sl_a2dp_enviar enviar, void *ctx)
{
	int rc = 0;

	if (a->pendientes) {
		memset(a->pcm + (size_t)a->pendientes * a->sbc.canales, 0,
		       (SL_SBC_MUESTRAS - a->pendientes) * a->sbc.canales * sizeof(s16));
		a->pendientes = SL_SBC_MUESTRAS;
		rc = una_trama(a, enviar, ctx);
	}
	return rc ?: cerrar_paquete(a, enviar, ctx);
}
