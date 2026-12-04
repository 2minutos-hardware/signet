// SPDX-License-Identifier: GPL-2.0
/*
 * La marca de signet_marca.c (la del kernel y la TA), en espacio de usuario:
 *     prueba_marca ID CANALES < pcm > pcm_marcado
 * PCM de 16 bits intercalado. La salida lleva el retardo de la marca
 * (SL_MARCA_RETARDO muestras de silencio al principio) y el final completo.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include "signet_marca.h"

/* Lo único de la capa de plataforma que necesita la marca. */
void sl_sha256(const u8 *datos, size_t n, u8 salida[32])
{
	SHA256(datos, n, salida);
}

int main(int argc, char **argv)
{
	static s16 buf[4096 * 8];
	static struct sl_marca m;
	unsigned int canales;
	size_t n;
	s16 *cola;
	void *mem;

	if (argc != 3 || strlen(argv[1]) != 16)
		return 2;
	canales = (unsigned int)atoi(argv[2]);
	if (canales < 1 || canales > 8)
		return 2;
	mem = malloc(sl_marca_memoria(canales));
	cola = malloc((size_t)SL_MARCA_RETARDO * canales * sizeof(s16));
	if (!mem || !cola)
		return 2;
	sl_marca_iniciar(&m, argv[1], canales, mem);
	while ((n = fread(buf, 2 * canales, 4096, stdin)) > 0) {
		sl_marca_aplicar(&m, buf, n);
		fwrite(buf, 2 * canales, n, stdout);
	}
	sl_marca_terminar(&m, cola);
	fwrite(cola, 2 * canales, SL_MARCA_RETARDO, stdout);
	return 0;
}
