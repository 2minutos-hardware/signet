/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Registro de eventos del firmware (TCG2, «crypto agile») y PCR 7 previsto.
 *
 * Cuando el firmware recibe una actualización de dbx (lista de prohibidos de
 * Secure Boot), el PCR 7 del siguiente arranque cambia y O, sellado al PCR 7
 * de siempre, deja de abrirse. Antes de reiniciar, con S cargado, el módulo
 * vuelve a sellar S para el PCR 7 que habrá. No acepta ese valor del espacio
 * de usuario (root es el adversario): lo calcula él, repitiendo los eventos
 * del PCR 7 del registro del firmware, comprobando que dan el PCR 7 real, y
 * cambiando los datos del evento de dbx por los que hay ahora en el firmware.
 * Como el firmware solo acepta actualizaciones de dbx firmadas con una KEK,
 * root no puede inventarse un PCR 7.
 */
#ifndef SIGNET_REGISTRO_H
#define SIGNET_REGISTRO_H

#include "signet_plat.h"

/* GUID de db y dbx (EFI_IMAGE_SECURITY_DATABASE_GUID), tal como va en memoria. */
extern const u8 sl_guid_db[16];

/*
 * Repite el PCR `pcr` (banco SHA-256) con los eventos del registro `reg`.
 * Si `dbx` no es NULL, el evento de la variable dbx (EV_EFI_VARIABLE_DRIVER_
 * CONFIG) se calcula con esos datos en lugar de los que se midieron.
 * `dbx_medido`/`ndbx_medido`, si no son NULL, apuntan a los datos de dbx del
 * registro (o NULL si no hay evento de dbx).
 * 0 si va bien; -EBADMSG si el registro no se entiende.
 */
int sl_registro_pcr(const u8 *reg, size_t n, unsigned int pcr,
		    const u8 *dbx, size_t ndbx, u8 valor[32],
		    const u8 **dbx_medido, size_t *ndbx_medido);

/*
 * Política de O para unos valores dados de los PCR fijos (7 y 14), calculada
 * sin el TPM: PolicyAuthorize(K, policyRef vacía) y PolicyPCR(7, 14).
 */
void sl_politica_o(const u8 nombre_k[34], const u8 pcr7[32], const u8 pcr14[32],
		   u8 digest[32]);

#endif
