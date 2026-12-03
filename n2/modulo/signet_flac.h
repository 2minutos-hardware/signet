/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Decodificador FLAC para el entorno seguro (kernel en N2, TA en N1): una
 * trama FLAC completa -> PCM de 16 bits intercalado. Solo aritmética entera y
 * sin memoria dinámica: el espacio de trabajo lo da quien llama.
 *
 * Admite todo FLAC de 16 bits: subtramas constantes, literales, de predictor
 * fijo (órdenes 0 a 4) y LPC (hasta orden 32); residuo Rice y Rice2 con
 * escapes; bits desperdiciados; estéreo izquierda/lado, lado/derecha y
 * medio/lado; y comprueba los CRC-8 de la cabecera y CRC-16 de la trama.
 */
#ifndef SIGNET_FLAC_H
#define SIGNET_FLAC_H

#include "signet_plat.h"

#ifndef EBADMSG			/* la TA de OP-TEE no tiene errno.h */
#define EBADMSG 74
#endif

#define SL_FLAC_MAX_BLOQUE	4608	/* el máximo del subconjunto «streamable» */
#define SL_FLAC_MAX_CANALES	8
/* Lo más que ocupa una trama de `c` canales y `m` muestras: cabecera (16),
 * subtramas literales de hasta 17 bits con su cabecera, y el CRC-16. */
#define SL_FLAC_MAX_TRAMA(c, m)	(16 + (size_t)(c) * (2 + ((size_t)(m) * 17 + 7) / 8) + 2)

/*
 * Decodifica `trama` (de `n` bytes). `frecuencia` y `canales` son los de las
 * reglas: la trama tiene que coincidir con ellos y no pasar de `max_muestras`
 * por canal. `trabajo` tiene sitio para canales * max_muestras enteros de 32
 * bits y `pcm` para canales * max_muestras de 16. Devuelve las muestras por
 * canal escritas en `pcm` (intercaladas) o -EBADMSG si la trama no es válida.
 */
int sl_flac_trama(const u8 *trama, size_t n, u32 frecuencia, unsigned int canales,
		  s32 *trabajo, s16 *pcm, size_t max_muestras);

#endif
