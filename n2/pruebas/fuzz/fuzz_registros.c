// SPDX-License-Identifier: GPL-2.0
/*
 * Lo que llega de root por ioctl y se analiza en el kernel: listas de
 * revocaciones, aprobaciones, revocaciones de la autoridad, aprobaciones
 * locales y la cadena de certificados de otro dispositivo; y la repetición del
 * PCR 7 con un registro de eventos. El primer byte elige.
 */
#include "signet_tpm.h"
#include "signet_registro.h"

int LLVMFuzzerTestOneInput(const u8 *d, size_t n)
{
	struct sl_lista l;
	struct sl_aprobacion ap;
	struct sl_aprobacion_local al;
	struct sl_revocacion rv;
	struct sl_der der[8];
	struct sl_var_sb medidas[SL_VARS_SB], nuevas[SL_VARS_SB] = { 0 };
	u8 v[32], id[8] = { 0 };

	if (n < 1)
		return 0;
	switch (d[0] % 6) {
	case 0:
		if (!sl_leer_lista(d + 1, n - 1, &l))
			sl_lista_tiene(&l, id);
		break;
	case 1:
		sl_leer_aprobacion(d + 1, n - 1, &ap);
		break;
	case 2:
		sl_leer_local(d + 1, n - 1, &al);
		break;
	case 3:
		sl_leer_revocacion(d + 1, n - 1, &rv);
		break;
	case 4:
		sl_partir_der(d + 1, n - 1, der, 8);
		break;
	default:
		if (!sl_registro_pcr(d + 1, n - 1, 7, NULL, v, medidas)) {
			nuevas[SL_VAR_DB].datos = (const u8 *)"\\x01\\x02";
			nuevas[SL_VAR_DB].n = 2;
			sl_registro_pcr(d + 1, n - 1, 7, nuevas, v, NULL);
		}
		break;
	}
	return 0;
}
