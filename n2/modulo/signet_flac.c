// SPDX-License-Identifier: GPL-2.0
/* Decodificador FLAC. Véase signet_flac.h y la especificación de FLAC (RFC 9639). */
#include "signet_flac.h"

struct bits {
	const u8 *b;
	size_t n, pos;		/* en bits */
	int mal;
};

static u32 leer(struct bits *r, unsigned int k)
{
	u32 v = 0;

	if (k > 32 || r->pos + k > r->n * 8) {
		r->mal = 1;
		return 0;
	}
	while (k--) {
		v = v << 1 | ((r->b[r->pos >> 3] >> (7 - (r->pos & 7))) & 1);
		r->pos++;
	}
	return v;
}

static s32 leer_s(struct bits *r, unsigned int k)
{
	u32 v;

	if (!k)
		return 0;
	v = leer(r, k);
	if (k < 32 && (v >> (k - 1)) & 1)
		v |= ~0u << k;		/* extensión de signo */
	return (s32)v;
}

/* Código unario: ceros hasta un uno; devuelve cuántos ceros. */
static u32 unario(struct bits *r)
{
	u32 q = 0;

	while (!r->mal) {
		if (r->pos >= r->n * 8) {
			r->mal = 1;
			break;
		}
		if ((r->b[r->pos >> 3] >> (7 - (r->pos & 7))) & 1) {
			r->pos++;
			break;
		}
		r->pos++;
		if (++q > 1u << 24) {	/* una trama mal formada no nos tiene aquí */
			r->mal = 1;
			break;
		}
	}
	return q;
}

static u8 crc8(const u8 *d, size_t n)
{
	u8 c = 0;
	int i;

	while (n--) {
		c ^= *d++;
		for (i = 0; i < 8; i++)
			c = c & 0x80 ? (u8)(c << 1 ^ 0x07) : (u8)(c << 1);
	}
	return c;
}

static u16 crc16(const u8 *d, size_t n)
{
	u16 c = 0;
	int i;

	while (n--) {
		c ^= (u16)(*d++ << 8);
		for (i = 0; i < 8; i++)
			c = c & 0x8000 ? (u16)(c << 1 ^ 0x8005) : (u16)(c << 1);
	}
	return c;
}

/* Residuo de una subtrama (tras las muestras de calentamiento). */
static int residuo(struct bits *r, unsigned int bloque, unsigned int orden, s32 *x)
{
	unsigned int metodo = leer(r, 2), particiones, p, i, k = orden;
	unsigned int bits_param, escape;

	if (metodo > 1)
		return -EBADMSG;
	bits_param = metodo ? 5 : 4;
	escape = metodo ? 31 : 15;
	particiones = 1u << leer(r, 4);
	if (r->mal || bloque % particiones || bloque / particiones < orden)
		return -EBADMSG;
	for (p = 0; p < particiones; p++) {
		unsigned int m = bloque / particiones - (p ? 0 : orden);
		unsigned int param = leer(r, bits_param);

		if (param == escape) {
			unsigned int nb = leer(r, 5);

			for (i = 0; i < m; i++)
				x[k++] = leer_s(r, nb);
		} else {
			for (i = 0; i < m; i++) {
				u32 v = unario(r) << param | leer(r, param);

				x[k++] = (s32)(v >> 1) ^ -(s32)(v & 1);
			}
		}
		if (r->mal)
			return -EBADMSG;
	}
	return 0;
}

static int subtrama(struct bits *r, unsigned int bloque, unsigned int bps, s32 *x)
{
	unsigned int tipo, desperdicio = 0, i, j, orden;

	if (leer(r, 1))			/* relleno a cero */
		return -EBADMSG;
	tipo = leer(r, 6);
	if (leer(r, 1))
		desperdicio = unario(r) + 1;
	if (r->mal || desperdicio >= bps)
		return -EBADMSG;
	bps -= desperdicio;

	if (tipo == 0) {			/* constante */
		s32 v = leer_s(r, bps);

		for (i = 0; i < bloque; i++)
			x[i] = v;
	} else if (tipo == 1) {			/* literal */
		for (i = 0; i < bloque; i++)
			x[i] = leer_s(r, bps);
	} else if (tipo >= 8 && tipo <= 12) {	/* predictor fijo */
		orden = tipo - 8;
		if (orden > bloque)
			return -EBADMSG;
		for (i = 0; i < orden; i++)
			x[i] = leer_s(r, bps);
		if (residuo(r, bloque, orden, x))
			return -EBADMSG;
		/*
		 * Una trama maliciosa puede desbordar los acumuladores: se calcula
		 * en 64 bits y se envuelve sin signo (sin comportamiento indefinido);
		 * lo que se salga de 16 bits se rechaza al final.
		 */
		for (i = orden; i < bloque; i++) {
			s64 p = 0;

			switch (orden) {
			case 1: p = x[i - 1]; break;
			case 2: p = 2 * (s64)x[i - 1] - x[i - 2]; break;
			case 3: p = 3 * (s64)x[i - 1] - 3 * (s64)x[i - 2] + x[i - 3]; break;
			case 4: p = 4 * (s64)x[i - 1] - 6 * (s64)x[i - 2] + 4 * (s64)x[i - 3] - x[i - 4]; break;
			default: break;		/* orden 0: el residuo es la muestra */
			}
			x[i] = (s32)((u32)x[i] + (u32)p);
		}
	} else if (tipo >= 32) {		/* LPC */
		s32 coef[32];
		unsigned int precision;
		int desplaza;

		orden = tipo - 31;
		if (orden > bloque)
			return -EBADMSG;
		for (i = 0; i < orden; i++)
			x[i] = leer_s(r, bps);
		precision = leer(r, 4) + 1;
		desplaza = leer_s(r, 5);
		if (precision == 16 || desplaza < 0)
			return -EBADMSG;
		for (i = 0; i < orden; i++)
			coef[i] = leer_s(r, precision);
		if (r->mal || residuo(r, bloque, orden, x))
			return -EBADMSG;
		for (i = orden; i < bloque; i++) {
			s64 suma = 0;

			for (j = 0; j < orden; j++)
				suma += (s64)coef[j] * x[i - 1 - j];
			x[i] = (s32)((u32)x[i] + (u32)(suma >> desplaza));
		}
	} else {
		return -EBADMSG;
	}
	if (r->mal)
		return -EBADMSG;
	for (i = 0; desperdicio && i < bloque; i++)
		x[i] = (s32)((u32)x[i] << desperdicio);
	return 0;
}

int sl_flac_trama(const u8 *trama, size_t n, u32 frecuencia, unsigned int canales,
		  s32 *trabajo, s16 *pcm, size_t max_muestras)
{
	static const u32 frec[12] = { 0, 88200, 176400, 192000, 8000, 16000, 22050,
				      24000, 32000, 44100, 48000, 96000 };
	struct bits r = { trama, n, 0, 0 };
	unsigned int cb, cf, cc, ct, bloque, nc, c, i, cab;
	u32 f = 0;

	if (n < 10 || leer(&r, 14) != 0x3FFE || leer(&r, 1))
		return -EBADMSG;
	leer(&r, 1);				/* estrategia de bloque */
	cb = leer(&r, 4);
	cf = leer(&r, 4);
	cc = leer(&r, 4);
	ct = leer(&r, 3);
	if (leer(&r, 1))
		return -EBADMSG;
	/* número de trama o de muestra, en UTF-8 «extendido» */
	{
		u32 b = leer(&r, 8);
		int extra = b < 0x80 ? 0 : b >= 0xFE ? 6 : b >= 0xFC ? 5 : b >= 0xF8 ? 4 :
			    b >= 0xF0 ? 3 : b >= 0xE0 ? 2 : b >= 0xC0 ? 1 : -1;

		if (extra < 0)
			return -EBADMSG;
		while (extra--)
			if ((leer(&r, 8) & 0xC0) != 0x80)
				return -EBADMSG;
	}
	if (cb == 0)
		return -EBADMSG;
	bloque = cb == 1 ? 192 : cb <= 5 ? 576u << (cb - 2) : cb == 6 ? leer(&r, 8) + 1 :
		 cb == 7 ? leer(&r, 16) + 1 : 256u << (cb - 8);
	if (cf == 0)
		f = frecuencia;			/* la de las reglas (STREAMINFO) */
	else if (cf < 12)
		f = frec[cf];
	else if (cf == 12)
		f = leer(&r, 8) * 1000;
	else if (cf == 13)
		f = leer(&r, 16);
	else if (cf == 14)
		f = leer(&r, 16) * 10;
	else
		return -EBADMSG;
	cab = (unsigned int)(r.pos / 8);
	if (r.mal || leer(&r, 8) != crc8(trama, cab))
		return -EBADMSG;
	/* Solo lo que dicen las reglas: 16 bits, esa frecuencia y esos canales. */
	nc = cc < 8 ? cc + 1 : 2;
	if ((ct != 4 && ct != 0) || cc > 10 || f != frecuencia || nc != canales ||
	    nc > SL_FLAC_MAX_CANALES || bloque > SL_FLAC_MAX_BLOQUE || bloque > max_muestras)
		return -EBADMSG;

	for (c = 0; c < nc; c++) {
		/* el canal «lado» lleva un bit más */
		unsigned int bps = 16 + ((cc == 8 && c == 1) || (cc == 9 && c == 0) ||
					 (cc == 10 && c == 1));

		if (subtrama(&r, bloque, bps, trabajo + c * max_muestras))
			return -EBADMSG;
	}
	/* relleno hasta el byte y CRC-16 de toda la trama */
	r.pos = (r.pos + 7) & ~(size_t)7;
	if (r.pos / 8 + 2 != n || leer(&r, 16) != crc16(trama, n - 2))
		return -EBADMSG;

	for (i = 0; i < bloque; i++) {
		s32 *x0 = trabajo + i, *x1 = trabajo + max_muestras + i;
		s64 a = *x0, b = nc > 1 ? *x1 : 0;

		if (cc == 8) {			/* izquierda, lado */
			b = a - b;
		} else if (cc == 9) {		/* lado, derecha */
			a = a + b;
		} else if (cc == 10) {		/* medio, lado */
			s64 medio = a * 2 + (b & 1);

			a = (medio + b) / 2;	/* medio + b y medio - b son pares */
			b = (medio - b) / 2;
		}
		for (c = 0; c < nc; c++) {
			s64 v = c == 0 ? a : c == 1 ? b : trabajo[c * max_muestras + i];

			if (v > 32767 || v < -32768)
				return -EBADMSG;
			pcm[i * nc + c] = (s16)v;
		}
	}
	return (int)bloque;
}
