/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Registro de eventos del firmware (TCG2, «crypto agile») y PCR 7 previsto.
 *
 * Cuando el firmware recibe una actualización de dbx (lista de prohibidos de
 * Secure Boot) o de db, KEK o PK (por ejemplo, los certificados nuevos de
 * Microsoft de 2023), el PCR 7 del siguiente arranque cambia y O, sellado al
 * PCR 7 de siempre, deja de abrirse. Antes de reiniciar, con S cargado, el módulo
 * vuelve a sellar S para el PCR 7 que habrá. No acepta ese valor del espacio
 * de usuario (root es el adversario): lo calcula él, repitiendo los eventos
 * del PCR 7 del registro del firmware, comprobando que dan el PCR 7 real, y
 * cambiando los datos de los eventos de esas variables por los que hay ahora
 * en el firmware. Como el firmware solo acepta actualizaciones de db y dbx
 * firmadas con una KEK, de KEK firmadas con la PK y de PK firmadas con la PK
 * vieja, root no puede inventarse un PCR 7.
 */
#ifndef SIGNET_REGISTRO_H
#define SIGNET_REGISTRO_H

#include "signet_plat.h"

/* Las variables de Secure Boot que se miden en el PCR 7 y se pueden
 * actualizar (firmadas con la clave del nivel superior). */
enum { SL_VAR_PK, SL_VAR_KEK, SL_VAR_DB, SL_VAR_DBX, SL_VARS_SB };
extern const char *const sl_nombres_sb[SL_VARS_SB];	/* "PK", "KEK", "db", "dbx" */
struct sl_var_sb {
	const u8 *datos;	/* NULL: la del registro, sin cambios */
	size_t n;
};

/*
 * Repite el PCR `pcr` (banco SHA-256) con los eventos del registro `reg`.
 * Si `nuevas` no es NULL (SL_VARS_SB entradas), el evento de cada variable de
 * Secure Boot (EV_EFI_VARIABLE_DRIVER_CONFIG) que tenga datos se calcula con
 * ellos en lugar de los que se midieron. En `medidas` (si no es NULL) salen
 * los datos medidos de cada una (datos NULL si no hay evento).
 * 0 si va bien; -EBADMSG si el registro no se entiende.
 */
int sl_registro_pcr(const u8 *reg, size_t n, unsigned int pcr,
		    const struct sl_var_sb *nuevas, u8 valor[32],
		    struct sl_var_sb *medidas);

/*
 * El evento EV_IPL del PCR `pcr` cuya descripción es `desc` (con su NUL), como
 * los que mide shim en el PCR 14 («MokList»): su resumen SHA-256. 0 si hay
 * exactamente uno; -ENOENT si no hay; -EBADMSG si está repetido o el registro
 * no se entiende.
 */
int sl_registro_ipl(const u8 *reg, size_t n, unsigned int pcr, const char *desc,
		    u8 resumen[32]);

/*
 * Comprueba una lista MOK (listas de firmas EFI, como MokListRT): solo puede
 * tener certificados X.509 cuyo SHA-256 esté en `permitidos`, y resúmenes
 * SHA-256 de binarios. 0; -EPERM con el SHA-256 del primer certificado ajeno
 * en `ajeno` (ceros si es otro tipo de entrada); -EBADMSG si no se entiende.
 */
int sl_mok_comprobar(const u8 *lista, size_t n, const u8 (*permitidos)[32], size_t np,
		     u8 ajeno[32]);

/*
 * Política de O para unos valores dados de los PCR fijos (7 y 14), calculada
 * sin el TPM: PolicyAuthorize(K, policyRef vacía) y PolicyPCR(7, 14).
 */
void sl_politica_o(const u8 nombre_k[34], const u8 pcr7[32], const u8 pcr14[32],
		   u8 digest[32]);

#endif
