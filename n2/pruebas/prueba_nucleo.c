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
 *   prueba_nucleo PUERTO identidad DIR       DIR/identidad.der: certificado de la EK y cadena
 *   prueba_nucleo - reto DIR_B SALIDA        la llave: comprueba la EK de B y le pone un reto
 *   arrancar ... -a RETO NIVEL SALIDA        el que envía: resuelve el reto (sin otro)
 *   arrancar ... -A RETO NIVEL SALIDA RETO_DE_B DIR_OTRO ATEST_OTRO NIVEL_OTRO
 *                                            B: comprueba al que envía y atestigua para él
 *   arrancar ... -e RETO DIR_B NIVEL ATESTACIÓN LICENCIA REGLAS SALIDA
 *                                            la llave: comprueba a B y le copia la licencia
 *   arrancar ... -L LISTA                    acepta la lista de revocaciones de la
 *                                            tienda; la usan las opciones que siguen
 *   prueba_nucleo PUERTO reiniciar-pcr       pone a cero el PCR de fase (si es 16 o 23)
 *
 * SIGNET_INTERMEDIOS=ARCHIVO: intermedios de la cadena de la EK que no están
 * en el TPM (DER seguidos), como el de AMD y el de Microsoft para Pluton.
 *   prueba_nucleo - id DIR
 *   prueba_nucleo - marca CLAVE CANALES < pcm > pcm_marcado   (CLAVE: W en hex)
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "signet_autoridad.h"
#include "signet_tienda.h"
#include "signet_config.h"
#include "signet_marca.h"
#include "signet_tpm.h"

static struct sl_tpm t;

static void morir(const char *que, int rc);
static void leer(const char *dir, const char *nombre, u8 *b, size_t cap, size_t *n);

/* Como el módulo: si el dueño puso PIN, emparejar, transferir o desemparejar
 * sin recibo lo piden (aquí, de SIGNET_PIN). */
static void exigir_pin(const u8 secreto[SL_TAM_SECRETO])
{
	const char *pin = getenv("SIGNET_PIN");
	int rc;

	if (sl_pin_puesto(&t, secreto) <= 0)
		return;
	rc = sl_pin_comprobar(&t, secreto, (const u8 *)(pin ? pin : ""), pin ? strlen(pin) : 0);
	if (rc)
		morir("PIN", rc);
}

static int leer_apl(const char *ruta, struct sl_aprobacion_local *al);

/* Estados de arranque que acepta este dispositivo en otro: los de sus
 * aprobaciones locales (enter-initrd de UKI aprobadas). */
static int estados_validos(const char *dir, u8 (*validos)[32])
{
	char dir_v[600], ruta_v[1200];
	struct dirent *dv;
	int n = 0;
	DIR *dd;

	snprintf(dir_v, sizeof(dir_v), "%s/locales", dir);
	dd = opendir(dir_v);
	while (dd && n < 16 && (dv = readdir(dd))) {
		struct sl_aprobacion_local alv;

		snprintf(ruta_v, sizeof(ruta_v), "%s/%s", dir_v, dv->d_name);
		if (strstr(dv->d_name, ".apl") && !leer_apl(ruta_v, &alv))
			memcpy(validos[n++], alv.pcr, 32);
	}
	if (dd)
		closedir(dd);
	return n;
}

/* Lista de revocaciones aceptada con -L (si la hay). */
static struct sl_lista lista_mem, *lista;

/* Antes de una operación de propiedad: ni este dispositivo ni el otro revocados. */
static void revocaciones(struct sl_tpm *t, const u8 *secreto, const struct sl_lista *l,
			 const struct sl_blob *propio, const struct sl_blob *otro)
{
	u8 a[8], b[8];
	int rc;

	if (sl_id_binario(propio, a) || (otro && sl_id_binario(otro, b)))
		morir("ID", -EINVAL);
	rc = sl_comprobar_revocaciones(t, secreto, l, a, otro ? b : NULL);
	if (rc)
		morir("revocaciones", rc);
}

static void leer_reto(const char *ruta, struct sl_reto *r)
{
	size_t n;

	leer(NULL, ruta, (u8 *)r, sizeof(*r), &n);
	if (n != SL_TAM_RETO)
		morir(ruta, -EINVAL);
}

static void morir(const char *que, int rc)
{
	fflush(stdout);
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
		static struct sl_blob crea[4];

		rc = sl_aprovisionar(&t, &fase, &fijos, secreto, &base, &dpub, &dpriv,
				     &kpub, &kpriv, &opub, &opriv, crea);
		if (rc)
			morir("aprovisionar", rc);
		escribir_blob(argv[3], "d.crea", &crea[0]);
		escribir_blob(argv[3], "d.ticket", &crea[1]);
		escribir_blob(argv[3], "k.crea", &crea[2]);
		escribir_blob(argv[3], "k.ticket", &crea[3]);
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
	if (!strcmp(argv[2], "identidad") && argc == 4) {
		static u8 b[SL_TAM_CERTS];
		size_t n;
		FILE *f;
		char ruta[600];

		rc = sl_exportar_ek(&t, b, sizeof(b), &n);
		if (rc)
			morir("identidad", rc);
		snprintf(ruta, sizeof(ruta), "%s/identidad.der", argv[3]);
		f = fopen(ruta, "wb");
		if (!f || fwrite(b, 1, n, f) != n)
			morir(ruta, -EIO);
		fclose(f);
		printf("EK y cadena del TPM en %s (%zu bytes)\n", ruta, n);
		return 0;
	}
	if (!strcmp(argv[2], "reto") && argc == 5) {
		static u8 b[SL_TAM_CERTS];
		struct sl_der der[SL_MAX_CADENA + 1];
		struct sl_reto r;
		u8 xy[64];
		size_t n;
		int k;
		FILE *f;

		leer(argv[3], "identidad.der", b, sizeof(b), &n);
		k = sl_partir_der(b, n, der, SL_MAX_CADENA + 1);
		/* el primero es el de la EK; los demás, su cadena (más los de disco) */
		for (i = 0; i < t.nintermedios && k < SL_MAX_CADENA + 1; i++)
			der[k++] = t.intermedios[i];
		if (k < 1 || sl_verificar_ek(&der[0], der + 1, k - 1, xy))
			morir("reto", SL_E_CADENA);
		leer_blob(argv[3], "k.pub", &kpub);
		rc = sl_reto(xy, &kpub, &r);
		if (rc)
			morir("reto", rc);
		f = fopen(argv[4], "wb");
		if (!f || fwrite(&r, 1, sizeof(r), f) != sizeof(r))
			morir(argv[4], -EIO);
		fclose(f);
		printf("EK de B comprobada; reto para su K en %s\n", argv[4]);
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
			struct sl_reto r;
			struct sl_atestacion a;
			u8 datos[32];
			FILE *f;

			if (!strcmp(argv[i], "-L") && i + 1 < argc) {
				/* La lista de revocaciones de la tienda. */
				static u8 bl[SL_TAM_LISTA(SL_MAX_REVOCADOS)];
				size_t nb;

				leer(NULL, argv[i + 1], bl, sizeof(bl), &nb);
				rc = sl_leer_lista(bl, nb, &lista_mem);
				if (!rc)
					rc = sl_aceptar_lista(&t, secreto, &signet_tienda, &lista_mem);
				if (rc)
					morir("lista de revocaciones", rc);
				lista = &lista_mem;
				printf("lista de revocaciones n.º %u aceptada (%u dispositivos revocados)\n",
				       lista->version, lista->n);
			} else if (!strcmp(argv[i], "-a") && i + 3 < argc) {
				/* B: resuelve el reto y certifica su D con K. */
				static struct sl_blob crea[4];

				leer_reto(argv[i + 1], &r);
				leer_blob(argv[3], "d.pub", &dpub);
				leer_blob(argv[3], "d.priv", &dpriv);
				leer_blob(argv[3], "d.crea", &crea[0]);
				leer_blob(argv[3], "d.ticket", &crea[1]);
				leer_blob(argv[3], "k.crea", &crea[2]);
				leer_blob(argv[3], "k.ticket", &crea[3]);
				revocaciones(&t, secreto, lista, &dpub, NULL);
				sl_datos_atestacion(r.nonce, (unsigned int)atoi(argv[i + 2]), &dpub, NULL, datos);
				rc = sl_atestar(&t, secreto, &kpub, &kpriv, &dpub, &dpriv, crea, &r,
						datos, &a);
				if (rc)
					morir("atestar", rc);
				f = fopen(argv[i + 3], "wb");
				if (!f || fwrite(&a, 1, sizeof(a), f) != sizeof(a))
					morir(argv[i + 3], -EIO);
				fclose(f);
				printf("atestación de este dispositivo en %s\n", argv[i + 3]);
			} else if (!strcmp(argv[i], "-A") && i + 7 < argc) {
				/* B, que va a recibir: comprueba primero al que envía
				 * (su atestación para un reto de B), y solo entonces
				 * resuelve su reto y atestigua para él.
				 * -A RETO NIVEL SALIDA RETO_DE_B DIR_OTRO ATEST_OTRO NIVEL_OTRO */
				static struct sl_blob crea[4], ko, dko, cdo, cko;
				static u8 validos[16][32];
				struct sl_reto r2;
				struct sl_atestacion ao;
				size_t na;
				int nvalidos;

				leer_reto(argv[i + 4], &r2);
				leer_blob(argv[i + 5], "k.pub", &ko);
				leer_blob(argv[i + 5], "d.pub", &dko);
				leer_blob(argv[i + 5], "d.crea", &cdo);
				leer_blob(argv[i + 5], "k.crea", &cko);
				leer(NULL, argv[i + 6], (u8 *)&ao, sizeof(ao), &na);
				nvalidos = estados_validos(argv[3], validos);
				sl_datos_atestacion(r2.nonce, (unsigned int)atoi(argv[i + 7]), &dko, NULL, datos);
				rc = sl_comprobar_atestacion(&t, &r2, &ko, &dko, &cdo, &cko, &fase,
							     (const u8 (*)[32])validos, nvalidos,
							     datos, &ao);
				if (rc)
					morir("comprobar al que envía", rc);
				leer_blob(argv[3], "d.pub", &dpub);
				revocaciones(&t, secreto, lista, &dpub, &dko);
				printf("el que envía es un dispositivo Signet de verdad y no está revocado\n");
				leer_reto(argv[i + 1], &r);
				leer_blob(argv[3], "d.priv", &dpriv);
				leer_blob(argv[3], "d.crea", &crea[0]);
				leer_blob(argv[3], "d.ticket", &crea[1]);
				leer_blob(argv[3], "k.crea", &crea[2]);
				leer_blob(argv[3], "k.ticket", &crea[3]);
				sl_datos_atestacion(r.nonce, (unsigned int)atoi(argv[i + 2]), &dpub, &dko, datos);
				rc = sl_atestar(&t, secreto, &kpub, &kpriv, &dpub, &dpriv, crea, &r,
						datos, &a);
				if (rc)
					morir("atestar", rc);
				f = fopen(argv[i + 3], "wb");
				if (!f || fwrite(&a, 1, sizeof(a), f) != sizeof(a))
					morir(argv[i + 3], -EIO);
				fclose(f);
				printf("atestación de este dispositivo, solo para ese, en %s\n", argv[i + 3]);
			} else if (!strcmp(argv[i], "-x") && i + 2 < argc) {
				/* B: libera su copia y firma el recibo. */
				u8 c[SL_TAM_COPIA], recibo[SL_TAM_RECIBO];
				size_t nc;

				u8 cc[SL_TAM_PRESTAMO];

				leer(NULL, argv[i + 1], cc, sizeof(cc), &nc);
				memcpy(c, cc, sizeof(c));
				leer_blob(argv[3], "d.pub", &dpub);
				/* una copia o un préstamo (sus primeros 280 bytes son iguales) */
				rc = nc != SL_TAM_COPIA && nc != SL_TAM_PRESTAMO ? -EINVAL :
				     sl_liberar_copia(&t, secreto, &kpub, &kpriv, &dpub, c, recibo);
				if (rc)
					morir("liberar", rc);
				f = fopen(argv[i + 2], "wb");
				if (!f || fwrite(recibo, 1, sizeof(recibo), f) != sizeof(recibo))
					morir(argv[i + 2], -EIO);
				fclose(f);
				printf("copia liberada: este dispositivo ya no la abre; recibo en %s\n",
				       argv[i + 2]);
			} else if (!strcmp(argv[i], "-P") && i + 1 < argc) {
				/* Poner el PIN del dueño (si ya hay uno, el viejo en SIGNET_PIN). */
				const char *viejo = getenv("SIGNET_PIN");

				rc = sl_pin_poner(&t, secreto, (const u8 *)argv[i + 1], strlen(argv[i + 1]),
						  (const u8 *)(viejo ? viejo : ""), viejo ? strlen(viejo) : 0);
				if (rc)
					morir("poner el PIN", rc);
				printf("PIN del dueño puesto\n");
			} else if (!strcmp(argv[i], "-k") && i + 1 < argc) {
				/* Comprobar un PIN sin salir (para probar el bloqueo). */
				rc = sl_pin_comprobar(&t, secreto, (const u8 *)argv[i + 1], strlen(argv[i + 1]));
				printf("PIN %s: %s\n", argv[i + 1], rc ? sl_explicar(rc) : "correcto");
			} else if (!strcmp(argv[i], "-w") && i + 1 < argc) {
				sleep((unsigned int)atoi(argv[i + 1]));	/* con el TPM encendido */
			} else if (!strcmp(argv[i], "-g") && i + 2 < argc) {
				/* La llave: recoge copias o un préstamo con sus recibos. */
				static struct sl_blob kb, db;
				u8 recibo[SL_TAM_RECIBO];
				size_t nrec;

				leer_blob(argv[i + 1], "k.pub", &kb);
				leer_blob(argv[i + 1], "d.pub", &db);
				leer(NULL, argv[i + 2], recibo, sizeof(recibo), &nrec);
				rc = sl_recoger(&t, secreto, &db, &kb, recibo, nrec);
				if (rc)
					morir("recoger", rc);
				printf("recogido con su recibo\n");
			} else if (!strcmp(argv[i], "-t") && i + 9 < argc) {
				/* La llave: comprueba la otra llave y le vende o le presta.
				 * -t RETO DIR_R NIVEL ATESTACIÓN LICENCIA REGLAS venta|prestamo MS SALIDA */
				static struct sl_blob kr, dr, cr, ckr;
				static u8 validos[16][32];
				u8 lic[512], reglas[64], sal[SL_TAM_PRESTAMO];
				unsigned int nivel = (unsigned int)atoi(argv[i + 3]);
				int tipo = !strcmp(argv[i + 7], "venta") ? SL_VENTA : SL_PRESTAMO;
				size_t nl, nr, na, ns;
				int nvalidos = 0;
				char dir_v[600], ruta_v[1200];
				struct dirent *dv;
				DIR *dd;

				exigir_pin(secreto);
				leer_reto(argv[i + 1], &r);
				leer_blob(argv[i + 2], "k.pub", &kr);
				leer_blob(argv[i + 2], "d.pub", &dr);
				leer_blob(argv[i + 2], "d.crea", &cr);
				leer_blob(argv[i + 2], "k.crea", &ckr);
				leer(NULL, argv[i + 4], (u8 *)&a, sizeof(a), &na);
				snprintf(dir_v, sizeof(dir_v), "%s/locales", argv[3]);
				dd = opendir(dir_v);
				while (dd && nvalidos < 16 && (dv = readdir(dd))) {
					struct sl_aprobacion_local alv;

					snprintf(ruta_v, sizeof(ruta_v), "%s/%s", dir_v, dv->d_name);
					if (strstr(dv->d_name, ".apl") && !leer_apl(ruta_v, &alv))
						memcpy(validos[nvalidos++], alv.pcr, 32);
				}
				if (dd)
					closedir(dd);
				leer_blob(argv[3], "d.pub", &dpub);
				sl_datos_atestacion(r.nonce, nivel, &dr, &dpub, datos);
				rc = sl_comprobar_atestacion(&t, &r, &kr, &dr, &cr, &ckr, &fase,
							     (const u8 (*)[32])validos, nvalidos,
							     datos, &a);
				if (rc)
					morir("comprobar la atestación de la otra llave", rc);
				leer_blob(argv[3], "d.pub", &dpub);
				revocaciones(&t, secreto, lista, &dpub, &dr);
				leer(NULL, argv[i + 5], lic, sizeof(lic), &nl);
				leer(NULL, argv[i + 6], reglas, sizeof(reglas), &nr);
				if (nr < 6 || reglas[5] > nivel)
					morir("transferir: el lanzamiento exige un nivel mayor", -EPERM);
				leer_blob(argv[3], "d.pub", &dpub);
				leer_blob(argv[3], "d.priv", &dpriv);
				{
					u8 reg[SL_TAM_REGISTRO];
					char ruta_reg[600];

					rc = sl_transferir(&t, secreto, &dpub, &dpriv, &kpub, &kpriv, lic, nl,
							   reglas, nr, &dr, tipo,
							   strtoull(argv[i + 8], NULL, 10), sal, &ns, reg);
					if (rc)
						morir(tipo == SL_VENTA ? "vender" : "prestar", rc);
					f = fopen(argv[i + 9], "wb");
					if (!f || fwrite(sal, 1, ns, f) != ns)
						morir(argv[i + 9], -EIO);
					fclose(f);
					snprintf(ruta_reg, sizeof(ruta_reg), "%s.reg", argv[i + 9]);
					f = fopen(ruta_reg, "wb");
					if (!f || fwrite(reg, 1, sizeof(reg), f) != sizeof(reg))
						morir(ruta_reg, -EIO);
				}
				printf("%s: licencia para la otra llave en %s\n",
				       tipo == SL_VENTA ? "vendida" : "prestada", argv[i + 9]);
			} else if (!strcmp(argv[i], "-d") && i + 2 < argc) {
				/* La llave: desempareja a B con su recibo (o «-»: sin él). */
				static struct sl_blob kb, db;
				u8 recibo[SL_TAM_RECIBO];
				size_t nrec = 0;
				int sin = !strcmp(argv[i + 2], "-");

				if (sin)
					exigir_pin(secreto);

				leer_blob(argv[i + 1], "k.pub", &kb);
				leer_blob(argv[i + 1], "d.pub", &db);
				if (!sin)
					leer(NULL, argv[i + 2], recibo, sizeof(recibo), &nrec);
				rc = sl_desemparejar(&t, secreto, &db, &kb, recibo, nrec, sin);
				if (rc)
					morir("desemparejar", rc);
				printf("dispositivo desemparejado%s\n", sin ? " (sin recibo)" : "");
			} else if (!strcmp(argv[i], "-e") && i + 7 < argc) {
				/* La llave: comprueba a B y le copia la licencia. */
				static struct sl_blob kb, db, cd, ck;
				static u8 validos[16][32];
				u8 lic[512], reglas[64], et[SL_TAM_ETIQUETA], clave[256], copia[256];
				unsigned int nivel = (unsigned int)atoi(argv[i + 3]);
				size_t nl, nr, nc, na;
				int nvalidos = 0;
				char dir_v[600], ruta_v[1200];
				struct dirent *dv;
				DIR *dd;

				exigir_pin(secreto);
				leer_reto(argv[i + 1], &r);
				leer_blob(argv[i + 2], "k.pub", &kb);
				leer_blob(argv[i + 2], "d.pub", &db);
				leer_blob(argv[i + 2], "d.crea", &cd);
				leer_blob(argv[i + 2], "k.crea", &ck);
				leer(NULL, argv[i + 4], (u8 *)&a, sizeof(a), &na);
				/* Estados de arranque que esta llave acepta: los de sus
				 * aprobaciones locales (enter-initrd de UKI aprobadas). */
				snprintf(dir_v, sizeof(dir_v), "%s/locales", argv[3]);
				dd = opendir(dir_v);
				while (dd && nvalidos < 16 && (dv = readdir(dd))) {
					struct sl_aprobacion_local alv;

					snprintf(ruta_v, sizeof(ruta_v), "%s/%s", dir_v, dv->d_name);
					if (strstr(dv->d_name, ".apl") && !leer_apl(ruta_v, &alv))
						memcpy(validos[nvalidos++], alv.pcr, 32);
				}
				if (dd)
					closedir(dd);
				leer_blob(argv[3], "d.pub", &dpub);
				sl_datos_atestacion(r.nonce, nivel, &db, &dpub, datos);
				rc = sl_comprobar_atestacion(&t, &r, &kb, &db, &cd, &ck, &fase,
							     (const u8 (*)[32])validos, nvalidos,
							     datos, &a);
				if (rc)
					morir("comprobar la atestación de B", rc);
				leer_blob(argv[3], "d.pub", &dpub);
				revocaciones(&t, secreto, lista, &dpub, &db);
				printf("B es un dispositivo Signet de verdad (nivel %u)\n", nivel);
				leer(NULL, argv[i + 5], lic, sizeof(lic), &nl);
				leer(NULL, argv[i + 6], reglas, sizeof(reglas), &nr);
				if (nr < 6 || reglas[5] > nivel)
					morir("emparejar: el lanzamiento exige un nivel mayor que el de B", -EPERM);
				leer_blob(argv[3], "d.pub", &dpub);
				leer_blob(argv[3], "d.priv", &dpriv);
				{
					u8 nk[34], c[SL_TAM_COPIA];

					sl_nombre_de_publica(&kb, nk);
					rc = sl_copiar_para(&t, secreto, &dpub, &dpriv, lic, nl, reglas, nr,
							    &db, nk, (u8)nivel, c);
					if (rc)
						morir("copiar la licencia", rc);
					f = fopen(argv[i + 7], "wb");
					if (!f || fwrite(c, 1, sizeof(c), f) != sizeof(c))
						morir(argv[i + 7], -EIO);
				}
				(void)et; (void)clave; (void)copia; (void)nc;
				fclose(f);
				printf("licencia copiada para B en %s\n", argv[i + 7]);
			}
		}
		for (i = 4; i < argc; i++) {
			u8 lic[512], reglas[64], et[SL_TAM_ETIQUETA], clave[256], h[32];
			size_t nl, nr, nc, j;

			if (strcmp(argv[i], "-l") || i + 2 >= argc)
				continue;
			leer(NULL, argv[i + 1], lic, sizeof(lic), &nl);
			leer(NULL, argv[i + 2], reglas, sizeof(reglas), &nr);
			if (sl_reglas_lista(reglas, nr) > (lista ? lista->version : 0))
				morir("abrir: la compra exige una lista de revocaciones más nueva",
				      SL_E_SIN_LISTA);
			leer_blob(argv[3], "d.pub", &dpub);
			leer_blob(argv[3], "d.priv", &dpriv);
			(void)et;
			/* La original (256 bytes) o una copia (con su serie). */
			rc = sl_abrir_licencia(&t, secreto, &dpub, &dpriv, lic, nl, reglas, nr,
					       clave, sizeof(clave), &nc);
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
		static s16 buf[4096 * 8], cola[SL_MARCA_RETARDO * 8];
		unsigned int canales = (unsigned int)atoi(argv[4]);
		void *mem;
		size_t n;
		u8 w[32];
		int i;

		if (strlen(argv[3]) != 64 || canales < 1 || canales > 8)
			return 1;
		for (i = 0; i < 32; i++)
			if (sscanf(argv[3] + 2 * i, "%2hhx", &w[i]) != 1)
				return 1;
		mem = malloc(sl_marca_memoria(canales));
		if (!mem)
			return 1;
		sl_marca_iniciar(&m, w, canales, mem);
		while ((n = fread(buf, 2 * canales, 4096, stdin)) > 0) {
			sl_marca_aplicar(&m, buf, n);
			fwrite(buf, 2 * canales, n, stdout);
		}
		sl_marca_terminar(&m, cola);
		fwrite(cola, 2 * canales, SL_MARCA_RETARDO, stdout);
		return 0;
	}
	fprintf(stderr, "orden desconocida\n");
	return 1;
}
