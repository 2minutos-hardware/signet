// SPDX-License-Identifier: GPL-2.0
/* Una UKI no fiable (la da root para autoaprobarla) para signet_uki.c. */
#include "signet_uki.h"

int LLVMFuzzerTestOneInput(const u8 *d, size_t n)
{
	struct sl_uki u;
	const u8 *h;
	volatile u8 x = 0;
	size_t i;

	if (sl_uki_examinar(d, n, &u))
		return 0;
	/* Lo que el módulo hace luego con la firma: tiene que estar dentro. */
	for (i = 0; i < u.nfirma; i++)
		x ^= u.firma[i];
	sl_uki_hash_firmado(u.firma, u.nfirma, &h);
	return 0;
}
