// SPDX-License-Identifier: GPL-2.0
/*
 * El codificador SBC del módulo (signet_sbc.c), en espacio de usuario:
 *     prueba_sbc FRECUENCIA CANALES BITPOOL [MTU] < pcm > salida
 * PCM de 16 bits intercalado. Sin MTU, la salida son tramas SBC seguidas (lo
 * que entienden sbcdec, libsbc y ffmpeg -f sbc); con MTU, paquetes A2DP,
 * cada uno precedido de su longitud (u16, big-endian). Véase prueba_sbc.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include "signet_sbc.h"

static int enviar(void *ctx, const u8 *p, size_t n)
{
	u8 l[2] = { (u8)(n >> 8), (u8)n };

	(void)ctx;
	fwrite(l, 1, 2, stdout);
	fwrite(p, 1, n, stdout);
	return 0;
}

static int paquetes(char **argv)
{
	static struct sl_a2dp a;
	static s16 pcm[1000 * 2];
	unsigned int canales = (unsigned int)atoi(argv[2]);
	size_t n;

	if (sl_a2dp_iniciar(&a, (u32)atoi(argv[1]), canales, (u8)atoi(argv[3]),
			    (u16)atoi(argv[4])))
		return 2;
	/* trozos de 1000 muestras: no coinciden con las tramas de 128 */
	while ((n = fread(pcm, 2 * canales, 1000, stdin)) > 0)
		if (sl_a2dp_meter(&a, pcm, n, enviar, NULL))
			return 1;
	return sl_a2dp_terminar(&a, enviar, NULL) ? 1 : 0;
}

int main(int argc, char **argv)
{
	static s16 pcm[SL_SBC_MUESTRAS * 2];
	static u8 trama[SL_SBC_MAX_TRAMA];
	static struct sl_sbc e;
	unsigned int canales;
	size_t n;
	int r;

	if (argc == 5)
		return paquetes(argv);
	if (argc != 4)
		return 2;
	canales = (unsigned int)atoi(argv[2]);
	if (sl_sbc_iniciar(&e, (u32)atoi(argv[1]), canales, (u8)atoi(argv[3])))
		return 2;
	while ((n = fread(pcm, 2 * canales, SL_SBC_MUESTRAS, stdin)) > 0) {
		if (n < SL_SBC_MUESTRAS)	/* la última, con silencio */
			memset(pcm + n * canales, 0, (SL_SBC_MUESTRAS - n) * 2 * canales);
		r = sl_sbc_trama(&e, pcm, trama, sizeof(trama));
		if (r < 0)
			return 1;
		fwrite(trama, 1, (size_t)r, stdout);
	}
	return 0;
}
