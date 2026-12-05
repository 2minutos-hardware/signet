/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Codificador SBC (Bluetooth A2DP) para el entorno seguro: el audio de N2 se
 * codifica dentro del kernel y solo sale ya en SBC hacia el auricular, igual
 * que hacia ALSA sale ya marcado. Solo aritmética entera y sin memoria
 * dinámica.
 *
 * Una configuración, la habitual de alta calidad en A2DP: 8 subbandas, 16
 * bloques, asignación por sonoridad, estéreo conjunto (o mono), 16, 32, 44,1
 * o 48 kHz, y el bitpool que se dé (53: unos 328 kbit/s a 44,1 kHz).
 */
#ifndef SIGNET_SBC_H
#define SIGNET_SBC_H

#include "signet_plat.h"

#define SL_SBC_SUBBANDAS	8
#define SL_SBC_BLOQUES		16
#define SL_SBC_MUESTRAS		(SL_SBC_SUBBANDAS * SL_SBC_BLOQUES)	/* por canal y trama */
#define SL_SBC_MAX_TRAMA	(4 + 8 + (8 + 16 * 250 + 7) / 8)

struct sl_sbc {
	u8 frec;		/* código: 0 = 16 kHz, 1 = 32, 2 = 44,1, 3 = 48 */
	u8 canales;		/* 1 (mono) o 2 (estéreo conjunto) */
	u8 bitpool;
	s32 x[2][80];		/* las 80 últimas muestras de cada canal */
	s32 s[2][SL_SBC_BLOQUES][SL_SBC_SUBBANDAS];	/* subbandas, Q12 */
};

int sl_sbc_iniciar(struct sl_sbc *e, u32 frecuencia, unsigned int canales, u8 bitpool);
/* Bytes de cada trama SBC con esta configuración. */
size_t sl_sbc_tam_trama(const struct sl_sbc *e);
/*
 * Codifica SL_SBC_MUESTRAS muestras por canal (intercaladas) en una trama
 * SBC. Devuelve los bytes escritos en `salida` o un error negativo.
 */
int sl_sbc_trama(struct sl_sbc *e, const s16 *pcm, u8 *salida, size_t cap);

/*
 * Paquetes de audio A2DP (AVDTP, «media packets»): cabecera RTP (12 bytes:
 * versión 2, tipo 96, número de secuencia, marca de tiempo en muestras, SSRC
 * 1), un byte con el número de tramas SBC (como mucho 15) y las tramas, sin
 * pasar del MTU del canal L2CAP. Las muestras se juntan hasta completar
 * tramas; `enviar` recibe cada paquete lleno.
 */
#define SL_A2DP_MAX_PAQUETE	1024
struct sl_a2dp {
	struct sl_sbc sbc;
	u16 mtu, secuencia;
	u32 tiempo;			/* marca de tiempo RTP: muestras ya en paquetes */
	unsigned int por_paquete;	/* tramas SBC por paquete */
	unsigned int en_paquete;	/* tramas ya en el paquete que se llena */
	size_t npaquete;
	unsigned int pendientes;	/* muestras por canal en `pcm` */
	s16 pcm[SL_SBC_MUESTRAS * 2];
	u8 paquete[SL_A2DP_MAX_PAQUETE];
};
typedef int (*sl_a2dp_enviar)(void *ctx, const u8 *paquete, size_t n);
int sl_a2dp_iniciar(struct sl_a2dp *a, u32 frecuencia, unsigned int canales, u8 bitpool,
		    u16 mtu);
/* `muestras` por canal, intercaladas. 0 o el error de `enviar`. */
int sl_a2dp_meter(struct sl_a2dp *a, const s16 *pcm, size_t muestras,
		  sl_a2dp_enviar enviar, void *ctx);
/* Completa con silencio la última trama y envía el último paquete. */
int sl_a2dp_terminar(struct sl_a2dp *a, sl_a2dp_enviar enviar, void *ctx);

#endif
