/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Marca de agua del dispositivo, incrustada dentro del kernel.
 *
 * Espectro ensanchado: se suma a cada muestra +a o -a según una secuencia
 * pseudoaleatoria derivada del ID del dispositivo. La amplitud sigue el
 * volumen medio de la música en las últimas 1024 muestras (unos 43 dB por
 * debajo) más un suelo para que también haya marca en los silencios.
 *
 * Secuencia: el bloque b de 256 muestras sale de
 *     SHA-256("marca" || id (16 caracteres hex) || b en big-endian de 32 bits)
 * y el bit j del bloque (empezando por el más significativo del primer byte)
 * da +1 si es 1 y -1 si es 0. signet/marca.py genera exactamente la misma.
 */
#ifndef SIGNET_MARCA_H
#define SIGNET_MARCA_H

#include "signet_plat.h"

#define SL_MARCA_VENTANA 1024

struct sl_marca {
	char id[16];
	u32 bloque;
	int hay_bloque;
	u8 bits[32];
	u16 ventana[SL_MARCA_VENTANA];
	u32 suma;
	u32 pos;
	u64 muestra;
};

void sl_marca_iniciar(struct sl_marca *m, const char id[16]);
/* pcm: muestras de 16 bits intercaladas (orden de bytes de la CPU). */
void sl_marca_aplicar(struct sl_marca *m, s16 *pcm, size_t tramas,
		      unsigned int canales);

#endif
