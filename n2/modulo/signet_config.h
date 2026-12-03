/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Parámetros fijos de .signet N2. Van compilados en el módulo a propósito: si
 * el espacio de usuario pudiera elegir los PCR o la autoridad, podría sellar
 * S a un estado que no protege nada.
 */
#ifndef SIGNET_CONFIG_H
#define SIGNET_CONFIG_H

#include "signet_tpm.h"

/*
 * El arranque es shim -> UKI (kernel + initramfs + línea de órdenes en un solo
 * EFI firmado). systemd-stub mide la UKI en el PCR 11, y las fases del
 * arranque se marcan extendiendo también el PCR 11, como hace systemd:
 *
 *   "enter-initrd"   al empezar el initramfs  -> aquí S se puede desprecintar
 *   "leave-initrd"   al cerrar la fase        -> a partir de aquí, ya no
 *
 * La autoridad (la distribución) firma solo el estado "enter-initrd" de cada
 * UKI válida. Si firmara también las fases posteriores, cualquiera podría
 * desprecintar S después del cierre.
 */
/* Las pruebas en un TPM de verdad usan el 23 (se puede reiniciar) para no
 * tocar el 11 del sistema: -DSIGNET_PCR_FASE=23. */
#ifndef SIGNET_PCR_FASE
#define SIGNET_PCR_FASE		11
#endif
#define SIGNET_FASE_ENTRAR	"enter-initrd"
#define SIGNET_FASE_SALIR	"leave-initrd"

static inline void signet_pcrs_fase(struct sl_pcrs *p)
{
	memset(p, 0, sizeof(*p));
	sl_pcrs_poner(p, SIGNET_PCR_FASE);
}

/*
 * PCR que no cambian al actualizar el kernel y se sellan con su valor:
 *   7   Secure Boot (variables y certificados que verificaron el arranque)
 *  14   lista MOK de shim
 */
static inline void signet_pcrs_fijos(struct sl_pcrs *p)
{
	memset(p, 0, sizeof(*p));
	sl_pcrs_poner(p, 7);
	sl_pcrs_poner(p, 14);
}

/* Reglas binarias (24 bytes), ligadas a la licencia por la etiqueta OAEP. */
#define SIGNET_TAM_REGLAS	24
#define SIGNET_REGLAS_MAGIA	"SGR1"
/* Indicadores (byte 6): transferible, Bluetooth y códec FLAC (si no, PCM). */
#define SIGNET_REGLAS_TRANSFERIBLE	0x01
#define SIGNET_REGLAS_BLUETOOTH		0x02
#define SIGNET_REGLAS_FLAC		0x04
#define SIGNET_REGLAS_INDICADORES	0x07
#define SIGNET_NIVEL_N3		0
#define SIGNET_NIVEL_N2		1
#define SIGNET_NIVEL_N1		2

#endif
