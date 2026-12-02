// SPDX-License-Identifier: GPL-2.0
/*
 * signet-arranque: lo que hace el initramfs con signet.ko, antes de que arranque
 * nada más, y lo que hace el sistema al actualizarse. C estático, porque en un
 * initramfs no hay Python.
 *
 *   signet-arranque cargar DIR APROBACIONES [REVOCACIÓN]
 *       PCR 11 += "enter-initrd"; desprecinta S probando cada aprobación
 *       local de DIR/locales/; convierte en locales las aprobaciones de la
 *       autoridad que aún no lo estén (en APROBACIONES/); aplica la
 *       revocación si la hay; y cierra la fase (PCR 11 += "leave-initrd").
 *   signet-arranque aprovisionar DIR APROBACIONES
 *       PCR 11 += "enter-initrd"; el módulo crea el dispositivo (blobs en
 *       DIR, cifrados por el TPM), convierte las aprobaciones y cierra.
 *   signet-arranque cerrar
 *   signet-arranque convertir DIR APROBACIÓN.apr
 *       con el sistema ya arrancado (S en el kernel): aprobar una UKI nueva
 *       antes de reiniciar con ella.
 *   signet-arranque resellar DIR
 *       con el sistema ya arrancado, tras una actualización de dbx: el módulo
 *       sella S para el PCR 7 que habrá y lo deja en DIR/o_previsto.*. Al
 *       cargar se prueba O y, si no vale, O previsto, que pasa a ser O.
 *   signet-arranque aprobar-uki DIR UKI.efi
 *       con el sistema ya arrancado: el módulo aprueba él mismo una UKI firmada
 *       por la fundación (sin la autoridad) y deja la aprobación local en
 *       DIR/locales/UKI.efi.apl.
 *
 * Si systemd-pcrphase ya ha medido "enter-initrd" (lo dice su registro,
 * /run/log/systemd/tpm2-measure.log), no se extiende otra vez, y
 * "leave-initrd" lo extiende systemd al salir del initrd.
 *
 * Antes de nada, sube el lockdown del kernel a «confidentiality» (en
 * securityfs solo puede subir), así que la línea de órdenes de la UKI no
 * tiene que pedirlo.
 *
 * En las tres primeras, pase lo que pase, la fase se cierra: si no, otro
 * proceso podría desprecintar S después. Si el firmware no ha medido el
 * arranque (PCR 7, 11 o 14 a cero), no se hace nada más y se sale con 3: hay
 * que reiniciar.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "signet_uapi.h"

#define TAM_LOCAL	300

static int fd;

#define LOCKDOWN "/sys/kernel/security/lockdown"
#define REGISTRO_SYSTEMD "/run/log/systemd/tpm2-measure.log"
#define DIR_INTERMEDIOS "/etc/signet/intermedios_tpm"

static const char *motivo(void);
static void *leer(const char *dir, const char *nombre, size_t *n);

/*
 * Pasa al módulo los intermedios de la cadena de la EK que no están en el TPM
 * (*.der de DIR_INTERMEDIOS). Sin ese directorio no hace nada.
 */
static void dar_intermedios(void)
{
	static uint8_t b[16384];
	struct signet_blob s;
	struct dirent *de;
	size_t n = 0, m;
	DIR *d = opendir(DIR_INTERMEDIOS);
	uint8_t *c;

	if (!d)
		return;
	while ((de = readdir(d))) {
		if (!strstr(de->d_name, ".der") || !(c = leer(DIR_INTERMEDIOS, de->d_name, &m)))
			continue;
		if (n + m <= sizeof(b)) {
			memcpy(b + n, c, m);
			n += m;
		}
		free(c);
	}
	closedir(d);
	if (!n)
		return;
	s = (struct signet_blob){ (uintptr_t)b, (uint32_t)n, (uint32_t)n };
	if (ioctl(fd, SIGNET_IOC_INTERMEDIOS, &s))
		printf("  ✗ intermedios de la EK: %s\n", motivo());
	else
		printf("  ✓ %s\n", motivo());
}

/*
 * ¿Ha medido ya systemd la fase enter-initrd en el PCR 11? Su registro es
 * JSON-SEQ: un registro por medida, cada uno tras un byte 0x1E. Basta con
 * uno que hable del PCR 11 y de "enter-initrd".
 */
static int fase_de_systemd(void)
{
	size_t n = 0, i, j;
	char *b = NULL, *r;
	FILE *f = fopen(REGISTRO_SYSTEMD, "rb");
	int si = 0;

	if (!f)
		return 0;
	b = malloc(1 << 20);
	if (b)
		n = fread(b, 1, (1 << 20) - 1, f);
	fclose(f);
	if (!b)
		return 0;
	b[n] = 0;
	for (r = strtok(b, "\x1e"); r && !si; r = strtok(NULL, "\x1e")) {
		for (i = j = 0; r[i]; i++)	/* sin espacios: "pcr" : 11 -> "pcr":11 */
			if (r[i] != ' ' && r[i] != '\n' && r[i] != '\t')
				r[j++] = r[i];
		r[j] = 0;
		si = (strstr(r, "\"pcr\":11,") || strstr(r, "\"pcr\":11}")) &&
		     strstr(r, "\"enter-initrd\"");
	}
	free(b);
	return si;
}

/*
 * Sube el lockdown a «confidentiality». El archivo lista los modos con el
 * actual entre corchetes; escribir uno más alto lo sube, y nunca baja.
 */
static void subir_lockdown(void)
{
	char modos[128] = "";
	FILE *f = fopen(LOCKDOWN, "r+");

	if (!f) {
		printf("  ✗ no se puede abrir %s (¿securityfs montado?)\n", LOCKDOWN);
		return;
	}
	if (fgets(modos, sizeof(modos), f) && !strstr(modos, "[confidentiality]")) {
		rewind(f);
		fputs("confidentiality", f);
	}
	fclose(f);
	f = fopen(LOCKDOWN, "r");
	if (f && fgets(modos, sizeof(modos), f) && strstr(modos, "[confidentiality]"))
		printf("  ✓ lockdown: confidentiality\n");
	else
		printf("  ✗ no se ha podido subir el lockdown: el módulo será N3\n");
	if (f)
		fclose(f);
}

static const char *motivo(void)
{
	static struct signet_estado e;

	if (ioctl(fd, SIGNET_IOC_ESTADO, &e))
		return strerror(errno);
	return e.motivo;
}

static void *leer(const char *dir, const char *nombre, size_t *n)
{
	char ruta[1024];
	FILE *f;
	void *b;
	long t;

	snprintf(ruta, sizeof(ruta), "%s%s%s", dir, nombre ? "/" : "", nombre ? nombre : "");
	f = fopen(ruta, "rb");
	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	t = ftell(f);
	fseek(f, 0, SEEK_SET);
	b = malloc(t + 1);
	if (!b || fread(b, 1, t, f) != (size_t)t)
		exit(1);
	fclose(f);
	*n = t;
	return b;
}

static void escribir(const char *dir, const char *nombre, const void *b, size_t n)
{
	char ruta[1024];
	FILE *f;

	snprintf(ruta, sizeof(ruta), "%s/%s", dir, nombre);
	f = fopen(ruta, "wb");
	if (!f || fwrite(b, 1, n, f) != n) {
		perror(ruta);
		exit(1);
	}
	fclose(f);
}

static struct signet_blob blob(const void *p, size_t n)
{
	return (struct signet_blob){ (uintptr_t)p, (uint32_t)n, (uint32_t)n };
}

static int cerrar(void)
{
	if (ioctl(fd, SIGNET_IOC_CERRAR)) {
		printf("  ✗ no se ha podido cerrar la fase: %s\n", motivo());
		return 1;
	}
	printf("  ✓ %s\n", motivo());
	return 0;
}

/* Convierte una aprobación de la autoridad en local (DIR/locales/NOMBRE.apl). */
static int convertir(const char *dir, const char *ruta_apr)
{
	size_t npub, npriv, napr;
	uint8_t *pub = leer(dir, "k.pub", &npub), *priv = leer(dir, "k.priv", &npriv);
	uint8_t *apr = leer(ruta_apr, NULL, &napr), local[TAM_LOCAL];
	const char *nombre = strrchr(ruta_apr, '/') ? strrchr(ruta_apr, '/') + 1 : ruta_apr;
	struct signet_convertir c;
	char dir_l[1024], fichero[512];

	if (!pub || !priv || !apr)
		return 1;
	c.k_pub = blob(pub, npub);
	c.k_priv = blob(priv, npriv);
	c.aprobacion = blob(apr, napr);
	c.local = (struct signet_blob){ (uintptr_t)local, 0, sizeof(local) };
	if (ioctl(fd, SIGNET_IOC_CONVERTIR, &c)) {
		printf("  ✗ %s: %s\n", nombre, motivo());
		return 1;
	}
	snprintf(dir_l, sizeof(dir_l), "%s/locales", dir);
	mkdir(dir_l, 0755);
	snprintf(fichero, sizeof(fichero), "%s.apl", nombre);
	escribir(dir_l, fichero, local, sizeof(local));
	printf("  ✓ %s: %s\n", nombre, motivo());
	return 0;
}

/* Convierte todas las aprobaciones de APROBACIONES que no tengan ya local. */
static void convertir_nuevas(const char *dir, const char *aprobaciones)
{
	struct dirent *de;
	DIR *d = opendir(aprobaciones);
	char ruta[1024];
	struct stat st;

	while (d && (de = readdir(d))) {
		if (!strstr(de->d_name, ".apr"))
			continue;
		snprintf(ruta, sizeof(ruta), "%s/locales/%s.apl", dir, de->d_name);
		if (!stat(ruta, &st))
			continue;
		snprintf(ruta, sizeof(ruta), "%s/%s", aprobaciones, de->d_name);
		convertir(dir, ruta);
	}
	if (d)
		closedir(d);
}

/* Prueba las aprobaciones locales con el objeto sellado `o` (o / o_previsto). */
static int cargar_con(const char *dir, const char *o, int *probadas)
{
	size_t nk1, nk2, no1, no2, nl;
	char n_pub[32], n_priv[32];
	uint8_t *kpub = leer(dir, "k.pub", &nk1), *kpriv = leer(dir, "k.priv", &nk2);
	uint8_t *opub, *opriv;
	char dir_l[1024];
	struct dirent *de;
	DIR *d;

	snprintf(n_pub, sizeof(n_pub), "%s.pub", o);
	snprintf(n_priv, sizeof(n_priv), "%s.priv", o);
	opub = leer(dir, n_pub, &no1);
	opriv = leer(dir, n_priv, &no2);
	if (!kpub || !kpriv || !opub || !opriv)
		return 1;
	snprintf(dir_l, sizeof(dir_l), "%s/locales", dir);
	d = opendir(dir_l);
	while (d && (de = readdir(d))) {
		struct signet_cargar c;
		uint8_t *local;

		if (!strstr(de->d_name, ".apl") || !(local = leer(dir_l, de->d_name, &nl)))
			continue;
		(*probadas)++;
		c.k_pub = blob(kpub, nk1);
		c.k_priv = blob(kpriv, nk2);
		c.o_pub = blob(opub, no1);
		c.o_priv = blob(opriv, no2);
		c.local = blob(local, nl);
		if (!ioctl(fd, SIGNET_IOC_CARGAR, &c)) {
			printf("  ✓ %s (%s, %s)\n", motivo(), de->d_name, o);
			closedir(d);
			return 0;
		}
		printf("    %s con %s: %s\n", de->d_name, o, motivo());
	}
	if (d)
		closedir(d);
	return 1;
}

static void renombrar(const char *dir, const char *de, const char *a)
{
	char r1[1024], r2[1024];

	snprintf(r1, sizeof(r1), "%s/%s", dir, de);
	snprintf(r2, sizeof(r2), "%s/%s", dir, a);
	rename(r1, r2);
}

static int cargar(const char *dir)
{
	struct stat st;
	char ruta[1024];
	int probadas = 0;

	snprintf(ruta, sizeof(ruta), "%s/o.pub", dir);
	if (stat(ruta, &st)) {
		printf("  ✗ no hay dispositivo en %s\n", dir);
		return 1;
	}
	if (!cargar_con(dir, "o", &probadas))
		return 0;
	/* Tras una actualización de dbx, el O previsto (resellar). */
	if (!cargar_con(dir, "o_previsto", &probadas)) {
		renombrar(dir, "o.pub", "o_anterior.pub");
		renombrar(dir, "o.priv", "o_anterior.priv");
		renombrar(dir, "o_previsto.pub", "o.pub");
		renombrar(dir, "o_previsto.priv", "o.priv");
		printf("  ✓ el O previsto pasa a ser O (el anterior queda como o_anterior)\n");
		return 0;
	}
	printf("  ✗ no se ha podido cargar el secreto (%d aprobaciones locales probadas)\n", probadas);
	/* Para depurar fallos intermitentes: los PCR antes de cerrar la fase. */
	if (system("tpm2_pcrread sha256:7,11,14 2>/dev/null | sed 's/^/    /'") == -1)
		printf("    (no se ha podido leer los PCR)\n");
	return 1;
}

static int aprobar_uki(const char *dir, const char *ruta)
{
	size_t nk1, nk2, nu;
	uint8_t *kpub = leer(dir, "k.pub", &nk1), *kpriv = leer(dir, "k.priv", &nk2);
	uint8_t *uki = leer(ruta, NULL, &nu), local[TAM_LOCAL];
	const char *nombre = strrchr(ruta, '/') ? strrchr(ruta, '/') + 1 : ruta;
	struct signet_aprobar_uki a;
	char dir_l[1024], fichero[512];

	if (!kpub || !kpriv || !uki) {
		printf("  ✗ falta el dispositivo o la UKI\n");
		return 1;
	}
	a.k_pub = blob(kpub, nk1);
	a.k_priv = blob(kpriv, nk2);
	a.uki = (uintptr_t)uki;
	a.tam_uki = nu;
	a.local = (struct signet_blob){ (uintptr_t)local, 0, sizeof(local) };
	if (ioctl(fd, SIGNET_IOC_APROBAR_UKI, &a)) {
		printf("  ✗ %s: %s\n", nombre, motivo());
		return 1;
	}
	snprintf(dir_l, sizeof(dir_l), "%s/locales", dir);
	mkdir(dir_l, 0755);
	snprintf(fichero, sizeof(fichero), "%s.apl", nombre);
	escribir(dir_l, fichero, local, sizeof(local));
	printf("  ✓ %s: %s\n", nombre, motivo());
	return 0;
}

static int resellar(const char *dir)
{
	static uint8_t np[1024], npriv[1024];
	size_t nk, no;
	uint8_t *kpub = leer(dir, "k.pub", &nk), *opub = leer(dir, "o.pub", &no);
	struct signet_resellar r;

	if (!kpub || !opub) {
		printf("  ✗ no hay dispositivo en %s\n", dir);
		return 1;
	}
	r.k_pub = blob(kpub, nk);
	r.o_pub = blob(opub, no);
	r.nuevo_pub = (struct signet_blob){ (uintptr_t)np, 0, sizeof(np) };
	r.nuevo_priv = (struct signet_blob){ (uintptr_t)npriv, 0, sizeof(npriv) };
	if (ioctl(fd, SIGNET_IOC_RESELLAR, &r)) {
		printf("  ✗ %s\n", motivo());
		return 1;
	}
	if (r.nuevo_pub.len) {
		escribir(dir, "o_previsto.pub", np, r.nuevo_pub.len);
		escribir(dir, "o_previsto.priv", npriv, r.nuevo_priv.len);
	}
	printf("  ✓ %s\n", motivo());
	return 0;
}

static void revocar(const char *ruta)
{
	size_t n;
	uint8_t *rev = leer(ruta, NULL, &n);
	struct signet_revocar r;

	if (!rev)
		return;
	r.revocacion = blob(rev, n);
	if (ioctl(fd, SIGNET_IOC_REVOCAR, &r))
		printf("  ✗ revocación: %s\n", motivo());
	else
		printf("  ✓ %s\n", motivo());
}

static int aprovisionar(const char *dir)
{
	static uint8_t b[6][1024];
	struct signet_aprovisionar a;
	int i;

	for (i = 0; i < 6; i++)
		(&a.d_pub)[i] = (struct signet_blob){ (uintptr_t)b[i], 0, 1024 };
	if (ioctl(fd, SIGNET_IOC_APROVISIONAR, &a)) {
		printf("  ✗ aprovisionar: %s\n", motivo());
		return 1;
	}
	escribir(dir, "d.pub", b[0], a.d_pub.len);
	escribir(dir, "d.priv", b[1], a.d_priv.len);
	escribir(dir, "k.pub", b[2], a.k_pub.len);
	escribir(dir, "k.priv", b[3], a.k_priv.len);
	escribir(dir, "o.pub", b[4], a.o_pub.len);
	escribir(dir, "o.priv", b[5], a.o_priv.len);
	printf("  ✓ %s (blobs en %s)\n", motivo(), dir);
	return 0;
}

int main(int argc, char **argv)
{
	int rc = 0;

	if (argc < 2) {
		fprintf(stderr, "uso: véase el comentario de signet_arranque.c\n");
		return 1;
	}
	subir_lockdown();
	fd = open("/dev/signet", O_RDWR);
	if (fd < 0) {
		perror("/dev/signet");
		return 1;
	}
	dar_intermedios();
	if (!strcmp(argv[1], "convertir") && argc == 4)
		return convertir(argv[2], argv[3]);
	if (!strcmp(argv[1], "resellar") && argc == 3)
		return resellar(argv[2]);
	if (!strcmp(argv[1], "aprobar-uki") && argc == 4)
		return aprobar_uki(argv[2], argv[3]);

	if (ioctl(fd, fase_de_systemd() ? SIGNET_IOC_ENTRAR_SYSTEMD : SIGNET_IOC_ENTRAR)) {
		printf("  ✗ %s\n", motivo());
	} else if (strcmp(argv[1], "cerrar")) {
		struct signet_estado e;

		/*
		 * Solo importa si se va a aprovisionar o cargar S: para cerrar sin
		 * más (por ejemplo, arrancando sin UKI, donde el PCR 11 está a cero
		 * porque no hay systemd-stub) no hace falta.
		 */
		if (!ioctl(fd, SIGNET_IOC_ESTADO, &e) && e.medidas_incompletas) {
			/* Sin medidas no se aprovisiona ni se carga: se cierra y se avisa. */
			printf("  ✗ %s\n", e.motivo);
			cerrar();
			return 3;
		}
	}
	if (!strcmp(argv[1], "cargar") && argc >= 4) {
		rc = cargar(argv[2]);
		if (!rc) {
			convertir_nuevas(argv[2], argv[3]);
			if (argc > 4)
				revocar(argv[4]);
		}
	} else if (!strcmp(argv[1], "aprovisionar") && argc == 4) {
		rc = aprovisionar(argv[2]);
		if (!rc)
			convertir_nuevas(argv[2], argv[3]);
	} else if (strcmp(argv[1], "cerrar")) {
		rc = 1;
	}
	return cerrar() || rc;
}
