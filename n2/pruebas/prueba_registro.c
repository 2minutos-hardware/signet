// SPDX-License-Identifier: GPL-2.0
/*
 * Prueba de signet_registro.c en espacio de usuario, con un registro de eventos
 * real (por ejemplo, /sys/kernel/security/tpm0/binary_bios_measurements de la
 * VM):
 *
 *   prueba_registro REGISTRO PCR                 repite el PCR y muestra PK, KEK, db, dbx
 *   prueba_registro REGISTRO 7 VAR=ARCHIVO...    PCR 7 previsto con esas variables
 *                                                (VAR: PK, KEK, db o dbx)
 *   prueba_registro - politica K.PUB PCR7 PCR14  política de O (hex)
 */
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>

#include "signet_registro.h"

void sl_sha256(const u8 *datos, size_t n, u8 salida[32])
{
	unsigned int l = 32;

	EVP_Digest(datos, n, salida, &l, EVP_sha256(), NULL);
}

static u8 *leer(const char *ruta, size_t *n)
{
	FILE *f = fopen(ruta, "rb");
	u8 *b;

	if (!f) {
		perror(ruta);
		exit(1);
	}
	b = malloc(4 << 20);
	*n = fread(b, 1, 4 << 20, f);
	fclose(f);
	return b;
}

static void hex(const u8 *b, size_t n)
{
	while (n--)
		printf("%02x", *b++);
	printf("\n");
}

static void de_hex(const char *s, u8 *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		sscanf(s + 2 * i, "%2hhx", &b[i]);
}

int main(int argc, char **argv)
{
	struct sl_var_sb medidas[SL_VARS_SB], nuevas[SL_VARS_SB];
	size_t n;
	u8 v[32], *reg;
	int rc, i, k;

	memset(nuevas, 0, sizeof(nuevas));
	if (argc == 6 && !strcmp(argv[2], "politica")) {
		u8 nombre[34], p7[32], p14[32], *pub;

		pub = leer(argv[3], &n);	/* TPM2B_PUBLIC: nombre = alg || H(área) */
		nombre[0] = 0x00;
		nombre[1] = 0x0b;
		sl_sha256(pub + 2, n - 2, nombre + 2);
		de_hex(argv[4], p7, 32);
		de_hex(argv[5], p14, 32);
		sl_politica_o(nombre, p7, p14, v);
		hex(v, 32);
		return 0;
	}
	if (argc < 3)
		return 2;
	reg = leer(argv[1], &n);
	for (i = 3; i < argc; i++) {
		const char *igual = strchr(argv[i], '=');
		size_t nd;

		for (k = 0; igual && k < SL_VARS_SB; k++)
			if (strlen(sl_nombres_sb[k]) == (size_t)(igual - argv[i]) &&
			    !strncmp(argv[i], sl_nombres_sb[k], (size_t)(igual - argv[i])))
				break;
		if (!igual || k == SL_VARS_SB) {
			fprintf(stderr, "%s: hace falta VAR=ARCHIVO (PK, KEK, db o dbx)\n", argv[i]);
			return 2;
		}
		nuevas[k].datos = leer(igual + 1, &nd);
		nuevas[k].n = nd;
	}
	rc = sl_registro_pcr(reg, n, (unsigned int)atoi(argv[2]), nuevas, v, medidas);
	if (rc) {
		fprintf(stderr, "registro no válido (%d)\n", rc);
		return 1;
	}
	hex(v, 32);
	for (k = 0; k < SL_VARS_SB; k++)
		fprintf(stderr, "%s medido: %zu bytes%s\n", sl_nombres_sb[k], medidas[k].n,
			medidas[k].datos ? "" : " (no hay evento)");
	return 0;
}
