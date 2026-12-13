// SPDX-License-Identifier: GPL-2.0
/* Una trama FLAC no fiable para signet_flac.c (el primer byte: canales). */
#include "signet_flac.h"

int LLVMFuzzerTestOneInput(const u8 *d, size_t n)
{
	static s32 w[SL_FLAC_MAX_BLOQUE * 2];
	static s16 pcm[SL_FLAC_MAX_BLOQUE * 2];

	if (n < 1)
		return 0;
	sl_flac_trama(d + 1, n - 1, 44100, 1 + (d[0] & 1), w, pcm, SL_FLAC_MAX_BLOQUE);
	return 0;
}
