// SPDX-License-Identifier: GPL-2.0
/*
 * Respuestas del TPM no fiables (alguien interpuesto en el bus): el núcleo de
 * signet.ko habla con un TPM falso que contesta lo que da el fuzzer, en las
 * órdenes que se usan en cada arranque y al leer el estado.
 */
#include "signet_tpm.h"
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const u8 *d, size_t n)
{
	static struct sl_tpm t;
	struct fuzz_tpm f = { d, n, 0 };
	u8 v[32], buf[4096];
	u64 c, ms;
	u32 r1, r2;
	size_t nb;
	int seguro;

	memset(&t, 0, sizeof(t));
	t.transporte = &f;
	sl_primaria(&t);
	sl_soltar(&t);
	sl_leer_pcr(&t, 7, v);
	sl_contador(&t, &c);
	sl_reloj(&t, &ms, &r1, &r2, &seguro);
	sl_exportar_ek(&t, buf, sizeof(buf), &nb);
	return 0;
}
