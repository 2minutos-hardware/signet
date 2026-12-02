// SPDX-License-Identifier: GPL-2.0
/*
 * Ejercita el núcleo de signet.ko (el mismo C que va en el kernel) contra un
 * swtpm, en espacio de usuario. Solo para pruebas: aquí S y la clave de la
 * canción sí pasan por un proceso de usuario, cosa que en el kernel no ocurre.
 *
 * PUERTO es el puerto TCP de un swtpm o la ruta de un TPM (/dev/tpmrm0).
 * Como S solo vive en el proceso, cada orden hace una secuencia completa:
 *
 *   prueba_nucleo PUERTO aprovisionar DIR [APROBACIÓN.apr...]
 *         crea C, D, K y O, y convierte las aprobaciones dadas en locales
 *         (en DIR/locales/)
 *   prueba_nucleo PUERTO extender SUCESO      (PCR 11, como systemd-stub o una fase)
 *   prueba_nucleo PUERTO arrancar DIR [-c APROBACIÓN.apr]... [-r REVOCACIÓN.rev]
 *                                     [-l LICENCIA REGLAS]
 *         prueba cada aprobación local hasta que una desprecinta S; convierte
 *         las aprobaciones nuevas; aplica la revocación; cierra la fase
 *         ("leave-initrd") y, con -l, desenvuelve la licencia e imprime
 *         SHA-256 de la clave de la canción
 *   prueba_nucleo PUERTO desprecintar DIR LOCAL.apl
 *   prueba_nucleo PUERTO contador
 *   prueba_nucleo PUERTO pcr N
 *   prueba_nucleo PUERTO ek                  comprueba la EK con su certificado
 *   prueba_nucleo PUERTO reiniciar-pcr       pone a cero el PCR de fase (si es 16 o 23)
 *
 * SIGNET_INTERMEDIOS=ARCHIVO: intermedios de la cadena de la EK que no están
 * en el TPM (DER seguidos), como el de AMD y el de Microsoft para Pluton.
 *   prueba_nucleo - id DIR
 *   prueba_nucleo - marca ID CANALES < pcm > pcm_marcado
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "signet_autoridad.h"
#include "signet_config.h"
#include "signet_marca.h"
#include "signet_tpm.h"

static struct sl_tpm t;

static void morir(const char *que, int rc)
{
	if (rc > 0)
		fprintf(stderr, "%s: el TPM responde 0x%03x\n", que, rc);
	else if (sl_explicar(rc))
		fprintf(stderr, "%s: %s\n", que, sl_explicar(rc));
	else
		fprintf(stderr, "%s: error %d (%s)\n", que, rc, strerror(-rc));
	exit(2);
}

static void leer(const char *dir, const char *nombre, u8 *b, size_t cap,
		 size_t *n)
{
	char ruta[512];
	FILE *f;

	if (dir)
		snprintf(ruta, sizeof(ruta), "%s/%s", dir, nombre);
	else
		snprintf(ruta, sizeof(ruta), "%s", nombre);
	f = fopen(ruta, "rb");
	if (!f) {
		perror(ruta);
		exit(1);
	}
	*n = fread(b, 1, cap, f);
	fclose(f);
}

static void leer_blob(const char *dir, const char *nombre, struct sl_blob *b)
{
	size_t n;

	leer(dir, nombre, b->datos, sizeof(b->datos), &n);
	b->n = (u16)n;
}

static void escribir_blob(const char *dir, const char *nombre,
			  const struct sl_blob *b)
{
	char ruta[512];
	FILE *f;

	snprintf(ruta, sizeof(ruta), "%s/%s", dir, nombre);
	f = fopen(ruta, "wb");
	if (!f || fwrite(b->datos, 1, b->n, f) != b->n) {
		perror(ruta);
		exit(1);
	}
	fclose(f);
}

static const char *base_nombre(const char *ruta)
{
	const char *b = strrchr(ruta, '/');

	return b ? b + 1 : ruta;
}

static void leer_apr(const char *ruta, struct sl_aprobacion *ap)
{
	u8 b[SL_TAM_APROBACION + 1];
	size_t n;

	leer(NULL, ruta, b, sizeof(b), &n);
	if (sl_leer_aprobacion(b, n, ap))
		morir(ruta, -EINVAL);
}

static int leer_apl(const char *ruta, struct sl_aprobacion_local *al)
{
	u8 b[SL_TAM_LOCAL + 1];
	size_t n;

	leer(NULL, ruta, b, sizeof(b), &n);
	return sl_leer_local(b, n, al);
}

/* Convierte la aprobación genérica en local y la guarda en DIR/locales/. */
static void convertir(const char *dir, const char *ruta_apr, const u8 *secreto,
		      u64 base, const struct sl_pcrs *fase,
		      const struct sl_blob *kpub, const struct sl_blob *kpriv)
{
	struct sl_aprobacion ap;
	struct sl_aprobacion_local al;
	u8 b[SL_TAM_LOCAL];
	char ruta[600];
	FILE *f;
	int rc;

	leer_apr(ruta_apr, &ap);
	rc = sl_convertir(&t, &signet_autoridad, fase, secreto, base, &ap, kpub, kpriv, &al);
	if (rc) {
		fprintf(stderr, "convertir %s: el TPM responde 0x%03x\n", base_nombre(ruta_apr), rc);
		return;
	}
	snprintf(ruta, sizeof(ruta), "%s/locales", dir);
	mkdir(ruta, 0755);
	snprintf(ruta, sizeof(ruta), "%s/locales/%s.apl", dir, base_nombre(ruta_apr));
	sl_escribir_local(&al, b);
	f = fopen(ruta, "wb");
	if (!f || fwrite(b, 1, sizeof(b), f) != sizeof(b))
		morir(ruta, -EIO);
	fclose(f);
	printf("aprobación %s (versión %u) convertida en local: umbral %llu\n",
	       base_nombre(ruta_apr), ap.version, (unsigned long long)al.umbral);
}

int main(int argc, char **argv)
{
	static struct sl_blob dpub, dpriv, kpub, kpriv, opub, opriv;
	struct sl_pcrs fase, fijos;
	struct sl_aprobacion_local al;
	u8 secreto[SL_TAM_SECRETO];
	u64 base = 0, c;
	char id[17];
	int puerto, rc, i;

	if (argc < 3) {
		fprintf(stderr, "uso: véase el comentario de prueba_nucleo.c\n");
		return 1;
	}
	if (argv[1][0] == '/') {
		int fd = open(argv[1], O_RDWR);

		if (fd < 0) {
			perror(argv[1]);
			return 1;
		}
		puerto = -fd;
	} else {
		puerto = atoi(argv[1]);
	}
	t.transporte = &puerto;
	if (getenv("SIGNET_INTERMEDIOS")) {
		static u8 b[16384];
		static struct sl_der der[SL_MAX_CADENA];
		size_t n;

		leer(NULL, getenv("SIGNET_INTERMEDIOS"), b, sizeof(b), &n);
		t.intermedios = der;
		t.nintermedios = sl_partir_der(b, n, der, SL_MAX_CADENA);
	}
	signet_pcrs_fase(&fase);
	signet_pcrs_fijos(&fijos);

	if (!strcmp(argv[2], "aprovisionar") && argc >= 4) {
		rc = sl_aprovisionar(&t, &fijos, secreto, &base, &dpub, &dpriv,
				     &kpub, &kpriv, &opub, &opriv);
		if (rc)
			morir("aprovisionar", rc);
		escribir_blob(argv[3], "d.pub", &dpub);
		escribir_blob(argv[3], "d.priv", &dpriv);
		escribir_blob(argv[3], "k.pub", &kpub);
		escribir_blob(argv[3], "k.priv", &kpriv);
		escribir_blob(argv[3], "o.pub", &opub);
		escribir_blob(argv[3], "o.priv", &opriv);
		sl_id_dispositivo(&dpub, id);
		printf("aprovisionado: ID %s; contador de revocación en su base %llu\n",
		       id, (unsigned long long)base);
		for (i = 4; i < argc; i++)
			convertir(argv[3], argv[i], secreto, base, &fase, &kpub, &kpriv);
		return 0;
	}
	if (!strcmp(argv[2], "extender") && argc == 4) {
		rc = sl_extender(&t, SIGNET_PCR_FASE, argv[3]);
		if (rc)
			morir("extender", rc);
		return 0;
	}
	if (!strcmp(argv[2], "ek") && argc == 3) {
		rc = sl_primaria(&t);
		if (rc)
			morir("ek", rc);
		sl_soltar(&t);
		printf("EK comprobada con su certificado (%d intermedios de disco); x = ",
		       t.nintermedios);
		for (i = 0; i < 8; i++)
			printf("%02x", t.ek_xy[i]);
		printf("…\n");
		return 0;
	}
	if (!strcmp(argv[2], "reiniciar-pcr") && argc == 3) {
		rc = sl_reiniciar_pcr(&t, SIGNET_PCR_FASE);
		if (rc)
			morir("reiniciar-pcr", rc);
		return 0;
	}
	if (!strcmp(argv[2], "pcr") && argc == 4) {
		u8 v[32];
		int i;

		rc = sl_leer_pcr(&t, (unsigned int)atoi(argv[3]), v);
		if (rc)
			morir("pcr", rc);
		for (i = 0; i < 32; i++)
			printf("%02x", v[i]);
		printf("\n");
		return 0;
	}
	if (!strcmp(argv[2], "contador") && argc == 3) {
		rc = sl_contador(&t, &c);
		if (rc)
			morir("contador", rc);
		printf("%llu\n", (unsigned long long)c);
		return 0;
	}
	if (!strcmp(argv[2], "arrancar") && argc >= 4) {
		char dir_l[600], ruta[1200];
		struct dirent *de;
		DIR *d;
		int abierto = 0;

		leer_blob(argv[3], "k.pub", &kpub);
		leer_blob(argv[3], "k.priv", &kpriv);
		leer_blob(argv[3], "o.pub", &opub);
		leer_blob(argv[3], "o.priv", &opriv);
		snprintf(dir_l, sizeof(dir_l), "%s/locales", argv[3]);
		d = opendir(dir_l);
		while (d && !abierto && (de = readdir(d))) {
			if (!strstr(de->d_name, ".apl"))
				continue;
			snprintf(ruta, sizeof(ruta), "%s/%s", dir_l, de->d_name);
			if (leer_apl(ruta, &al))
				continue;
			rc = sl_desprecintar(&t, &fase, &fijos, &al, &kpub, &kpriv,
					     &opub, &opriv, secreto, &base);
			if (!rc) {
				printf("S desprecintado con la aprobación local %s\n", de->d_name);
				abierto = 1;
			} else {
				printf("  (%s no vale: 0x%03x)\n", de->d_name, rc);
			}
		}
		if (d)
			closedir(d);
		for (i = 4; abierto && i < argc; i++) {
			if (!strcmp(argv[i], "-c") && i + 1 < argc) {
				convertir(argv[3], argv[++i], secreto, base, &fase, &kpub, &kpriv);
			} else if (!strcmp(argv[i], "-r") && i + 1 < argc) {
				u8 b[SL_TAM_REVOCACION + 1];
				struct sl_revocacion rv;
				size_t n;

				leer(NULL, argv[++i], b, sizeof(b), &n);
				if (sl_leer_revocacion(b, n, &rv))
					morir(argv[i], -EINVAL);
				rc = sl_revocar(&t, &signet_autoridad, secreto, base, &rv, &c);
				if (rc)
					printf("revocación rechazada: 0x%03x\n", rc);
				else
					printf("revocadas las versiones anteriores a la %u: contador = base + %llu\n",
					       rv.hasta, (unsigned long long)(c - base));
			}
		}
		rc = sl_extender(&t, SIGNET_PCR_FASE, SIGNET_FASE_SALIR);
		if (rc)
			morir("cerrar fase", rc);
		printf("fase cerrada (PCR %d: \"%s\")\n", SIGNET_PCR_FASE, SIGNET_FASE_SALIR);
		if (!abierto)
			morir("desprecintar", -EACCES);
		for (i = 4; i < argc; i++) {
			u8 lic[512], reglas[64], et[SL_TAM_ETIQUETA], clave[256], h[32];
			size_t nl, nr, nc, j;

			if (strcmp(argv[i], "-l") || i + 2 >= argc)
				continue;
			leer(NULL, argv[i + 1], lic, sizeof(lic), &nl);
			leer(NULL, argv[i + 2], reglas, sizeof(reglas), &nr);
			leer_blob(argv[3], "d.pub", &dpub);
			leer_blob(argv[3], "d.priv", &dpriv);
			sl_etiqueta_reglas(reglas, nr, et);
			rc = sl_desenvolver(&t, secreto, &dpub, &dpriv, lic, nl,
					    et, sizeof(et), clave, sizeof(clave), &nc);
			if (rc)
				morir("desenvolver", rc);
			sl_sha256(clave, nc, h);
			printf("clave desenvuelta (%zu bytes), SHA-256 ", nc);
			for (j = 0; j < 32; j++)
				printf("%02x", h[j]);
			printf("\n");
		}
		return 0;
	}
	if (!strcmp(argv[2], "desprecintar") && argc == 5) {
		leer_blob(argv[3], "k.pub", &kpub);
		leer_blob(argv[3], "k.priv", &kpriv);
		leer_blob(argv[3], "o.pub", &opub);
		leer_blob(argv[3], "o.priv", &opriv);
		if (leer_apl(argv[4], &al))
			morir(argv[4], -EINVAL);
		rc = sl_desprecintar(&t, &fase, &fijos, &al, &kpub, &kpriv, &opub,
				     &opriv, secreto, &base);
		if (rc)
			morir("desprecintar", rc);
		printf("S desprecintado\n");
		return 0;
	}
	if (!strcmp(argv[2], "id") && argc == 4) {
		leer_blob(argv[3], "d.pub", &dpub);
		if (sl_id_dispositivo(&dpub, id))
			morir("id", -EINVAL);
		printf("%s\n", id);
		return 0;
	}
	if (!strcmp(argv[2], "marca") && argc == 5) {
		static struct sl_marca m;
		s16 buf[4096];
		unsigned int canales = (unsigned int)atoi(argv[4]);
		size_t n;

		if (strlen(argv[3]) != 16 || !canales)
			return 1;
		sl_marca_iniciar(&m, argv[3]);
		while ((n = fread(buf, 2 * canales, 4096 / canales, stdin)) > 0) {
			sl_marca_aplicar(&m, buf, n, canales);
			fwrite(buf, 2 * canales, n, stdout);
		}
		return 0;
	}
	fprintf(stderr, "orden desconocida\n");
	return 1;
}
