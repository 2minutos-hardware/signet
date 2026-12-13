// SPDX-License-Identifier: GPL-2.0
/*
 * Cliente del mundo normal para la TA de .signet (N1). Solo transporta datos
 * cifrados: la licencia, las reglas y las tramas tal como van en el archivo.
 * No recibe nunca claves ni audio en claro; la TA devuelve como mucho un
 * código de resultado.
 *
 *   signet-n1 aprovisionar DIR      crea la clave del dispositivo en el TEE y
 *                                  guarda su módulo público en DIR/modulo.bin
 *   signet-n1 publica DIR           igual, sin crear (ya aprovisionado)
 *   signet-n1 reproducir DIR        DIR/licencia.bin, reglas.bin, marca.bin, tramas.bin
 *   signet-n1 trama-modificada DIR  ataque: cambia un byte de la 1.ª trama
 *   signet-n1 reglas-falsas DIR     ataque: rebaja el nivel mínimo a N3
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tee_client_api.h>

#include "signet_ta.h"

static TEEC_Context ctx;
static TEEC_Session ses;

static const char *explicar(TEEC_Result r)
{
	switch (r) {
	case TEEC_SUCCESS:			return "bien";
	case TEEC_ERROR_ITEM_NOT_FOUND:		return "el dispositivo no está aprovisionado (o falta la TA)";
	case TEEC_ERROR_ACCESS_CONFLICT:	return "el dispositivo ya estaba aprovisionado";
	case TEEC_ERROR_BAD_PARAMETERS:		return "la licencia no es para este dispositivo o sus reglas han sido modificadas";
	case TEEC_ERROR_BAD_FORMAT:		return "reglas o licencia mal formadas";
	case TEEC_ERROR_SECURITY:		return "OP-TEE se niega a cargar la TA: su firma no es de la fundación";
	case 0xFFFF3071:			return "la trama no supera la verificación (modificada o fuera de orden)";
	default:				return "error del TEE";
	}
}

static void morir(const char *que, TEEC_Result r, uint32_t origen)
{
	printf("  ✗ %s: %s (0x%08x, origen %u)\n", que, explicar(r), r, origen);
	exit(2);
}

static void *leer(const char *dir, const char *nombre, size_t *n)
{
	char ruta[512];
	FILE *f;
	void *b;
	long t;

	snprintf(ruta, sizeof(ruta), "%s/%s", dir, nombre);
	f = fopen(ruta, "rb");
	if (!f) {
		perror(ruta);
		exit(1);
	}
	fseek(f, 0, SEEK_END);
	t = ftell(f);
	fseek(f, 0, SEEK_SET);
	b = malloc(t ? t : 1);
	if (!b || fread(b, 1, t, f) != (size_t)t)
		exit(1);
	fclose(f);
	*n = t;
	return b;
}

static void abrir_sesion(void)
{
	TEEC_UUID uuid = SIGNET_TA_UUID;
	uint32_t origen;
	TEEC_Result r;

	r = TEEC_InitializeContext(NULL, &ctx);
	if (r)
		morir("abrir el TEE", r, 0);
	r = TEEC_OpenSession(&ctx, &ses, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origen);
	if (r)
		morir("abrir la sesión con la TA", r, origen);
}

static TEEC_Result orden(uint32_t cmd, void *a, size_t na, void *b, size_t nb,
			 int salida, size_t *nsalida)
{
	TEEC_Operation op = { 0 };
	uint32_t origen;
	TEEC_Result r;

	op.paramTypes = TEEC_PARAM_TYPES(
		a ? (salida ? TEEC_MEMREF_TEMP_OUTPUT : TEEC_MEMREF_TEMP_INPUT) : TEEC_NONE,
		b ? TEEC_MEMREF_TEMP_INPUT : TEEC_NONE, TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = a;
	op.params[0].tmpref.size = na;
	op.params[1].tmpref.buffer = b;
	op.params[1].tmpref.size = nb;
	r = TEEC_InvokeCommand(&ses, cmd, &op, &origen);
	if (nsalida)
		*nsalida = op.params[0].tmpref.size;
	return r;
}

/* ABRIR: licencia, reglas y la clave de marca cifrada (tres entradas). */
static TEEC_Result abrir(void *lic, size_t nl, void *reglas, size_t nr, void *w, size_t nw)
{
	TEEC_Operation op = { 0 };
	uint32_t origen;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_INPUT, TEEC_NONE);
	op.params[0].tmpref.buffer = lic;
	op.params[0].tmpref.size = nl;
	op.params[1].tmpref.buffer = reglas;
	op.params[1].tmpref.size = nr;
	op.params[2].tmpref.buffer = w;
	op.params[2].tmpref.size = nw;
	return TEEC_InvokeCommand(&ses, SIGNET_CMD_ABRIR, &op, &origen);
}

static void modulo(const char *dir, uint32_t cmd)
{
	uint8_t m[512];
	size_t n = sizeof(m);
	char ruta[512];
	TEEC_Result r;
	FILE *f;

	r = orden(cmd, m, n, NULL, 0, 1, &n);
	if (r)
		morir(cmd == SIGNET_CMD_APROVISIONAR ? "aprovisionar" : "leer la clave pública", r, 0);
	snprintf(ruta, sizeof(ruta), "%s/modulo.bin", dir);
	f = fopen(ruta, "wb");
	if (!f || fwrite(m, 1, n, f) != n)
		exit(1);
	fclose(f);
	printf("  ✓ clave del dispositivo %s en el TEE; módulo público (%zu bytes) en %s\n",
	       cmd == SIGNET_CMD_APROVISIONAR ? "creada" : "presente", n, ruta);
}

static void reproducir(const char *dir, int ataque)
{
	size_t nl, nr, nt, p = 0, enviadas = 0;
	uint8_t *lic = leer(dir, "licencia.bin", &nl);
	uint8_t *reglas = leer(dir, "reglas.bin", &nr);
	uint8_t *t = leer(dir, "tramas.bin", &nt);
	size_t nw;
	uint8_t *w = leer(dir, "marca.bin", &nw);
	TEEC_Result r;

	if (ataque == 2)
		reglas[5] = 0;			/* nivel mínimo N1 -> N3 */
	r = abrir(lic, nl, reglas, nr, w, nw);
	if (r)
		morir("abrir la canción", r, 0);
	printf("  ✓ la TA ha abierto la canción: el audio sale por el DAC seguro\n");
	while (p + 4 <= nt) {
		uint32_t n = (uint32_t)t[p] << 24 | t[p + 1] << 16 | t[p + 2] << 8 | t[p + 3];

		p += 4;
		if (ataque == 1 && enviadas == 0)
			t[p + 100] ^= 1;
		r = orden(SIGNET_CMD_TRAMA, t + p, n, NULL, 0, 0, NULL);
		if (r)
			morir("enviar una trama", r, 0);
		p += n;
		enviadas++;
	}
	orden(SIGNET_CMD_CERRAR, NULL, 0, NULL, 0, 0, NULL);
	printf("  → %zu tramas enviadas cifradas a la TA; el mundo normal no ha visto audio en claro\n",
	       enviadas);
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "uso: véase el comentario de signet_n1.c\n");
		return 1;
	}
	abrir_sesion();
	if (!strcmp(argv[1], "aprovisionar"))
		modulo(argv[2], SIGNET_CMD_APROVISIONAR);
	else if (!strcmp(argv[1], "publica"))
		modulo(argv[2], SIGNET_CMD_PUBLICA);
	else if (!strcmp(argv[1], "reproducir"))
		reproducir(argv[2], 0);
	else if (!strcmp(argv[1], "trama-modificada"))
		reproducir(argv[2], 1);
	else if (!strcmp(argv[1], "reglas-falsas"))
		reproducir(argv[2], 2);
	else
		return 1;
	TEEC_CloseSession(&ses);
	TEEC_FinalizeContext(&ctx);
	return 0;
}
