/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Marca de agua del dispositivo (versión 3), incrustada dentro del kernel (N2)
 * o del TEE (N1). La misma que signet/marca.py, con enteros.
 *
 * Patchwork en casillas tiempo-frecuencia: STFT de N = 2048 muestras con salto
 * H = 1024 y ventana sen(pi n / N); en cada trama, 32 casillas de 8 bins (bins
 * 24 a 279) suben o bajan 0,75 dB según los chips
 *     SHA-256("signet-marca3" || W (32 bytes) || k en big-endian u32)
 * donde W es la clave de marca secreta del dispositivo, que da la tienda
 * cifrada para su clave D (SPEC 6.4): nadie más puede estampar su marca.
 * (bit t, empezando por el más significativo del primer byte; 1 = sube). La
 * trama k cubre las muestras [k H - N, k H) de la canción. Todos los canales
 * llevan los mismos chips; se procesan de dos en dos (uno como parte real y
 * otro como imaginaria de una FFT compleja).
 *
 * La salida va N muestras por detrás de la entrada: las N primeras son
 * silencio, y al acabar la canción sl_marca_terminar() da las N últimas.
 */
#ifndef SIGNET_MARCA_H
#define SIGNET_MARCA_H

#include "signet_plat.h"

#define SL_MARCA_N		2048
#define SL_MARCA_H		1024
#define SL_MARCA_RETARDO	SL_MARCA_N	/* muestras por canal */

struct sl_marca {
	u8 clave[32];		/* W */
	unsigned int canales;
	u64 cuenta;		/* muestras por canal recibidas */
	s16 *entrada;		/* canales x N: las últimas N muestras (circular) */
	s32 *suma;		/* canales x N: lo que se suma, en 1/16 de LSB */
	s32 *re, *im;		/* N cada una: la FFT */
};

/* Bytes de memoria de trabajo para `canales` canales (los da quien llama). */
size_t sl_marca_memoria(unsigned int canales);
void sl_marca_iniciar(struct sl_marca *m, const u8 clave[32], unsigned int canales,
		      void *memoria);
/* pcm: `muestras` por canal, intercaladas; se marca en el sitio, con el retardo. */
void sl_marca_aplicar(struct sl_marca *m, s16 *pcm, size_t muestras);
/* Escribe en pcm las SL_MARCA_RETARDO últimas muestras por canal. */
void sl_marca_terminar(struct sl_marca *m, s16 *pcm);

#endif
