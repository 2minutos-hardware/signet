// SPDX-License-Identifier: GPL-2.0
/* Marca de agua del dispositivo. Véase signet_marca.h. */
#include "signet_marca.h"

/* FUERZA = 0,004 del volumen medio: suma/1024 * 0,004 = suma/256000. */
#define DIVISOR_FUERZA	256000u
/* Suelo: 0,0003 de fondo de escala, unos 10 en unidades de 16 bits. */
#define MINIMO		10

void sl_marca_iniciar(struct sl_marca *m, const char id[16])
{
	memset(m, 0, sizeof(*m));
	memcpy(m->id, id, 16);
}

static int bit_pn(struct sl_marca *m, u64 i)
{
	u32 b = (u32)(i / 256);
	unsigned int j = (unsigned int)(i % 256);

	if (!m->hay_bloque || m->bloque != b) {
		u8 entrada[5 + 16 + 4];

		memcpy(entrada, "marca", 5);
		memcpy(entrada + 5, m->id, 16);
		entrada[21] = b >> 24;
		entrada[22] = (b >> 16) & 0xff;
		entrada[23] = (b >> 8) & 0xff;
		entrada[24] = b & 0xff;
		sl_sha256(entrada, sizeof(entrada), m->bits);
		m->bloque = b;
		m->hay_bloque = 1;
	}
	return (m->bits[j / 8] >> (7 - j % 8)) & 1;
}

void sl_marca_aplicar(struct sl_marca *m, s16 *pcm, size_t tramas,
		      unsigned int canales)
{
	size_t t;
	unsigned int c;

	if (!canales)
		return;
	for (t = 0; t < tramas; t++, m->muestra++) {
		s16 *x = pcm + t * canales;
		s32 mono = 0, a;

		for (c = 0; c < canales; c++)
			mono += x[c];
		mono /= (s32)canales;
		if (mono < 0)
			mono = -mono;
		m->suma -= m->ventana[m->pos];
		m->ventana[m->pos] = (u16)mono;
		m->suma += (u32)mono;
		m->pos = (m->pos + 1) % SL_MARCA_VENTANA;

		a = (s32)(m->suma / DIVISOR_FUERZA) + MINIMO;
		if (!bit_pn(m, m->muestra))
			a = -a;
		for (c = 0; c < canales; c++) {
			s32 v = x[c] + a;

			x[c] = v > 32767 ? 32767 : v < -32768 ? -32768 : (s16)v;
		}
	}
}
