// SPDX-License-Identifier: GPL-2.0
/* Marca de agua del dispositivo (versión 2). Véase signet_marca.h. */
#include "signet_marca.h"
#include "signet_seno.h"

#define N	SL_MARCA_N
#define H	SL_MARCA_H
#define B0	24		/* primer bin de la primera casilla */
#define ANCHO	8		/* bins por casilla */
#define CASILLAS 32
#define LOG2N	11

size_t sl_marca_memoria(unsigned int canales)
{
	return (size_t)canales * N * (sizeof(s16) + sizeof(s32)) + 2 * N * sizeof(s32);
}

void sl_marca_iniciar(struct sl_marca *m, const u8 clave[32], unsigned int canales,
		      void *memoria)
{
	s32 *p = memoria;	/* alineada para s32 (la da kvmalloc, TEE_Malloc o malloc) */

	memset(m, 0, sizeof(*m));
	memcpy(m->clave, clave, 32);
	m->canales = canales;
	memset(memoria, 0, sl_marca_memoria(canales));
	m->suma = p;
	m->re = p + (size_t)canales * N;
	m->im = m->re + N;
	m->entrada = (void *)(m->im + N);
}

/* sen(pi m / N) en Q30, para 0 <= m <= N */
static s32 seno(u32 m)
{
	return m <= N / 2 ? sl_seno[m] : sl_seno[N - m];
}

/* cos y sen de 2 pi k / N, para 0 <= k < N / 2 */
static void giro(u32 k, s32 *c, s32 *s)
{
	u32 m = 2 * k;

	*s = seno(m);
	*c = m <= N / 2 ? seno(N / 2 - m) : -seno(m - N / 2);
}

/*
 * FFT compleja de N puntos, en el sitio, radix 2. La directa no escala (los
 * datos de entrada caben en 20 bits, así que la salida cabe en 31); la
 * inversa divide entre 2 en cada etapa, o sea entre N en total.
 */
static void fft(s32 *re, s32 *im, int inversa)
{
	u32 i, j, k, len;

	for (i = 1, j = 0; i < N; i++) {	/* orden de bits invertido */
		u32 b = N >> 1;

		for (; j & b; b >>= 1)
			j ^= b;
		j |= b;
		if (i < j) {
			s32 t = re[i];

			re[i] = re[j];
			re[j] = t;
			t = im[i];
			im[i] = im[j];
			im[j] = t;
		}
	}
	for (len = 2; len <= N; len <<= 1) {
		u32 mitad = len / 2, paso = N / len;

		for (i = 0; i < N; i += len) {
			for (k = 0; k < mitad; k++) {
				u32 a = i + k, b = a + mitad;
				s32 c, s;
				s64 tr, ti, ur = re[a], ui = im[a];

				giro(k * paso, &c, &s);
				if (inversa)
					s = -s;
				/* t = (c - i s) x[b]: e^(-i 2 pi k/len), o su conjugado */
				tr = ((s64)c * re[b] + (s64)s * im[b]) >> 30;
				ti = ((s64)c * im[b] - (s64)s * re[b]) >> 30;
				if (inversa) {
					re[a] = (s32)((ur + tr) >> 1);
					im[a] = (s32)((ui + ti) >> 1);
					re[b] = (s32)((ur - tr) >> 1);
					im[b] = (s32)((ui - ti) >> 1);
				} else {
					re[a] = (s32)(ur + tr);
					im[a] = (s32)(ui + ti);
					re[b] = (s32)(ur - tr);
					im[b] = (s32)(ui - ti);
				}
			}
		}
	}
}

static void chips(const struct sl_marca *m, u32 k, u8 bits[32])
{
	u8 entrada[13 + 32 + 4];

	memcpy(entrada, "signet-marca3", 13);
	memcpy(entrada + 13, m->clave, 32);
	entrada[45] = k >> 24;
	entrada[46] = (k >> 16) & 0xff;
	entrada[47] = (k >> 8) & 0xff;
	entrada[48] = k & 0xff;
	sl_sha256(entrada, sizeof(entrada), bits);
	memset(entrada, 0, sizeof(entrada));
}

/* La trama k = cuenta / H: las últimas N muestras de entrada. */
static void procesar_trama(struct sl_marca *m)
{
	u32 k = (u32)(m->cuenta / H), ini = (u32)(m->cuenta % N);	/* la más antigua */
	unsigned int c, t;
	u32 n, f;
	u8 bits[32];

	chips(m, k, bits);
	for (c = 0; c < m->canales; c += 2) {
		const s16 *a = m->entrada + (size_t)c * N;
		const s16 *b = c + 1 < m->canales ? a + N : NULL;
		s32 *sa = m->suma + (size_t)c * N, *sb = sa + N;

		for (n = 0; n < N; n++) {
			u32 p = (ini + n) % N;
			s32 w = seno(n) >> 15;			/* Q15 */

			m->re[n] = (a[p] * w) >> 11;		/* 16 + 4 bits */
			m->im[n] = b ? (b[p] * w) >> 11 : 0;
		}
		fft(m->re, m->im, 0);
		/* Solo cambian las casillas: el resto de bins, a cero (se suma la diferencia). */
		for (f = 0; f <= N / 2; f++) {
			s64 q = 0;

			if (f >= B0 && f < B0 + CASILLAS * ANCHO) {
				t = (f - B0) / ANCHO;
				q = (bits[t / 8] >> (7 - t % 8)) & 1 ? SL_MARCA_SUBE : SL_MARCA_BAJA;
			}
			m->re[f] = (s32)((q * m->re[f]) >> 30);
			m->im[f] = (s32)((q * m->im[f]) >> 30);
			if (f && f < N / 2) {
				m->re[N - f] = (s32)((q * m->re[N - f]) >> 30);
				m->im[N - f] = (s32)((q * m->im[N - f]) >> 30);
			}
		}
		fft(m->re, m->im, 1);
		for (n = 0; n < N; n++) {
			u32 p = (ini + n) % N;
			s32 w = seno(n) >> 15;

			sa[p] += (s32)(((s64)m->re[n] * w) >> 15);
			if (b)
				sb[p] += (s32)(((s64)m->im[n] * w) >> 15);
		}
	}
}

static void una_muestra(struct sl_marca *m, s16 *x)
{
	u32 p = (u32)(m->cuenta % N);
	unsigned int c;

	for (c = 0; c < m->canales; c++) {
		s16 *e = m->entrada + (size_t)c * N + p;
		s32 *s = m->suma + (size_t)c * N + p;
		s32 v = *e + ((*s + 8) >> 4);		/* la de hace N muestras, marcada */

		*e = x[c];
		*s = 0;
		x[c] = v > 32767 ? 32767 : v < -32768 ? -32768 : (s16)v;
	}
	m->cuenta++;
	if (m->cuenta % H == 0)
		procesar_trama(m);
}

void sl_marca_aplicar(struct sl_marca *m, s16 *pcm, size_t muestras)
{
	size_t i;

	for (i = 0; i < muestras; i++)
		una_muestra(m, pcm + i * m->canales);
}

void sl_marca_terminar(struct sl_marca *m, s16 *pcm)
{
	size_t i;

	memset(pcm, 0, (size_t)SL_MARCA_RETARDO * m->canales * sizeof(s16));
	for (i = 0; i < SL_MARCA_RETARDO; i++)
		una_muestra(m, pcm + i * m->canales);
}
