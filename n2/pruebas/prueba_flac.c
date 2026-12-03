// SPDX-License-Identifier: GPL-2.0
/*
 * Decodifica con signet_flac.c una serie de tramas FLAC sueltas.
 * Entrada (stdin): frecuencia (u32), canales (u32) y, por cada trama, su
 * longitud (u32) y sus bytes; todo en little-endian. Salida (stdout): el PCM de
 * 16 bits intercalado. Lo usa prueba_flac.py para comparar con el original.
 */
#include <stdio.h>
#include <stdlib.h>
#include "signet_flac.h"

static int leer32(u32 *v)
{
	u8 b[4];

	if (fread(b, 1, 4, stdin) != 4)
		return 0;
	*v = b[0] | b[1] << 8 | b[2] << 16 | (u32)b[3] << 24;
	return 1;
}

int main(void)
{
	static s32 w[SL_FLAC_MAX_BLOQUE * SL_FLAC_MAX_CANALES];
	static s16 pcm[SL_FLAC_MAX_BLOQUE * SL_FLAC_MAX_CANALES];
	static u8 trama[1 << 20];
	u32 frec, canales, n, k = 0;
	int r;

	if (!leer32(&frec) || !leer32(&canales))
		return 2;
	while (leer32(&n)) {
		if (n > sizeof(trama) || fread(trama, 1, n, stdin) != n)
			return 2;
		r = sl_flac_trama(trama, n, frec, canales, w, pcm, SL_FLAC_MAX_BLOQUE);
		if (r < 0) {
			fprintf(stderr, "trama %u: no válida (%d)\n", k, r);
			return 1;
		}
		fwrite(pcm, sizeof(s16) * canales, (size_t)r, stdout);
		k++;
	}
	return 0;
}
