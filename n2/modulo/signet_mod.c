// SPDX-License-Identifier: GPL-2.0
/*
 * signet.ko: reproductor .signet de nivel N2.
 *
 * El mismo módulo en todas las máquinas; descifra distinto en cada una porque
 * la clave de la canción solo la desenvuelve el TPM de esa máquina, con un
 * secreto S que solo conoce este módulo. Flujo:
 *
 *   arranque (initramfs):  ENTRAR (PCR 11 += "enter-initrd"), CARGAR
 *                          (desprecinta S con una aprobación local: la UKI de
 *                          este arranque, no revocada) o APROVISIONAR, y
 *                          CERRAR (PCR 11 += "leave-initrd": S ya no se puede
 *                          volver a desprecintar hasta reiniciar).
 *   actualizar:            CONVERTIR (la aprobación de la autoridad para una
 *                          UKI nueva pasa a local) y, ya arrancado con ella,
 *                          REVOCAR (las versiones anteriores dejan de valer).
 *   reproducir:            ABRIR (desenvuelve la clave dentro del kernel y
 *                          abre la tarjeta de sonido) y una trama por write().
 *
 * Ni la clave ni el audio en claro vuelven nunca al espacio de usuario: el
 * audio se descifra, se marca con el ID del dispositivo y va directo a ALSA.
 * Véase FASE2.md.
 */
#include <crypto/utils.h>
#include <linux/key.h>
#include <linux/verification.h>
#include <linux/vmalloc.h>
#include <linux/efi.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/scatterlist.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/tpm.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <crypto/aead.h>
#include <linux/delay.h>
#include <linux/net.h>
#include <net/sock.h>
#include <net/bluetooth/bluetooth.h>
#include <net/bluetooth/hci_core.h>
#include <net/bluetooth/l2cap.h>
#include <sound/core.h>
#include <sound/minors.h>
#include <sound/pcm.h>
#include <sound/pcm_params.h>

#include "signet_autoridad.h"
#include "signet_config.h"
#include "signet_flac.h"
#include "signet_sbc.h"
#include "signet_marca.h"
#include "signet_registro.h"
#include "signet_uki.h"
#include "signet_fundacion.h"
#include "signet_shim.h"
#include "signet_tienda.h"
#include "signet_tpm.h"
#include "signet_uapi.h"

#define TAM_NONCE_GCM	12
#define TAM_ETIQ_GCM	16
#define MAX_LICENCIA	512

/* Salidas de audio permitidas (card->driver). Nunca "Loopback" (snd-aloop). */
static const char *const salidas_permitidas[] = {
	"HDA-Intel",
	"USB-Audio",
	NULL,
};

/* -- Estado global: el secreto S y la fase de arranque ---------------------- */
static DEFINE_MUTEX(global);
static u8 secreto[SL_TAM_SECRETO];
static u64 base;		/* valor del contador NV al aprovisionar */
static u32 version_actual;	/* versión de la aprobación con la que se abrió S */
static bool secreto_cargado;
static bool cerrado;
/* La lista de revocaciones de la tienda aceptada en este arranque (o ninguna). */
static u8 *lista_buf;
static struct sl_lista lista;
static bool hay_lista;
/*
 * Si el firmware no ha podido medir el arranque (PCR 7, 14 o el 11 antes de
 * enter-initrd a cero), los PCR de este arranque no se repetirán: aprovisionar
 * ahora dejaría S sellado a un estado imposible y se perderían las compras.
 */
static bool medidas_incompletas;
/* Fases medidas por systemd-pcrphase (véase SIGNET_IOC_ENTRAR_SYSTEMD). */
static bool fases_systemd;
/* PCR 11 en enter-initrd: si sigue igual al reproducir, nadie cerró la fase. */
static u8 pcr_fase_entrada[32];
static bool hay_pcr_fase_entrada;

struct signet_fd {
	unsigned long pin_hasta;	/* jiffies: PIN comprobado hasta entonces */
	/* COMPROBAR: el dispositivo que envía, ya comprobado, hasta par_hasta */
	char par_id[17];
	unsigned long par_hasta;
	bool hay_par;
	struct mutex m;
	char motivo[SIGNET_TAM_MOTIVO];
	char id[17];
	bool abierto;
	struct crypto_aead *aead;
	struct file *pcm;
	struct snd_pcm_substream *ss;
	u32 canales, frecuencia, mpt, ntramas, siguiente;
	u8 iv[TAM_NONCE_GCM];
	u8 *buf;		/* aad (4 [+ cabecera FLAC]) || trama || etiqueta */
	size_t tambuf;
	bool flac;		/* códec FLAC (indicador de las reglas) */
	s32 *trabajo;		/* FLAC: canales * mpt enteros de 32 bits */
	s16 *muestras;		/* FLAC: la trama decodificada */
	struct sl_marca marca;
	void *mem_marca;	/* trabajo de la marca (sl_marca_memoria) */
	s16 *cola;		/* el final de la canción que la marca retiene */
	struct socket *bt;	/* Bluetooth: el canal L2CAP de audio, o NULL */
	struct sl_a2dp *a2dp;	/* Bluetooth: codificador SBC y paquetes */
	u64 bt_inicio;		/* ktime (ns) del primer paquete */
};

#define motivo(f, ...) snprintf((f)->motivo, sizeof((f)->motivo), __VA_ARGS__)

/*
 * N2 exige lockdown en modo confidentiality: en integrity, root aún puede
 * leer memoria del kernel (BPF, kprobes) y sacar la clave.
 */
static u32 nivel_efectivo(void)
{
	return security_locked_down(LOCKDOWN_BPF_READ_KERNEL) ?
		SIGNET_NIVEL_N2 : SIGNET_NIVEL_N3;
}

/* -- TPM ---------------------------------------------------------------------- */
/*
 * La EK del TPM, comprobada con su certificado la primera vez que hace falta
 * (en el initramfs). Desde entonces, todas las sesiones con sal van para ella.
 */
static u8 ek_xy[64];
static bool ek_comprobada;
/* Intermedios de disco (SIGNET_IOC_INTERMEDIOS). */
#define TAM_INTERMEDIOS	16384
static u8 *intermedios;
static struct sl_der intermedios_der[SL_MAX_CADENA];
static int nintermedios;

static struct sl_tpm *tpm_abrir(struct tpm_chip **chip)
{
	struct sl_tpm *t;

	*chip = tpm_default_chip();
	if (!*chip)
		return ERR_PTR(-ENODEV);
	if (tpm_try_get_ops(*chip)) {
		put_device(&(*chip)->dev);
		return ERR_PTR(-ENODEV);
	}
	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t) {
		tpm_put_ops(*chip);
		put_device(&(*chip)->dev);
		return ERR_PTR(-ENOMEM);
	}
	t->transporte = *chip;
	t->intermedios = intermedios_der;
	t->nintermedios = nintermedios;
	if (READ_ONCE(ek_comprobada)) {
		memcpy(t->ek_xy, ek_xy, sizeof(ek_xy));
		t->ek_ok = 1;
	}
	return t;
}

static void tpm_cerrar(struct sl_tpm *t, struct tpm_chip *chip)
{
	if (t->ek_ok && !READ_ONCE(ek_comprobada)) {
		memcpy(ek_xy, t->ek_xy, sizeof(ek_xy));
		WRITE_ONCE(ek_comprobada, true);
	}
	tpm_put_ops(chip);
	put_device(&chip->dev);
	kfree_sensitive(t);
}

/* "(0x…)" si rc es un código del TPM; nada si es un error con texto propio. */
static const char *codigo_tpm(long rc, char buf[24])
{
	if (rc > 0)
		snprintf(buf, 24, " (0x%lx)", rc);
	else
		buf[0] = 0;
	return buf;
}

static const char *explicar_tpm(int rc)
{
	if (sl_explicar(rc))
		return sl_explicar(rc);
	if (rc < 0)
		return "error de comunicación con el TPM";
	switch (rc & 0xfff) {
	case 0x126:
		return "esa aprobación está revocada: hay una versión posterior";
	case 0x1c4:
		return "este arranque no es el de esa aprobación (otra UKI, o la fase ya está cerrada)";
	case 0x2db:
		return "la firma no es válida (ni de la autoridad ni de este dispositivo)";
	case 0x99d:
		return "Secure Boot o la lista MOK han cambiado desde el aprovisionamiento";
	case 0x98e:
	case 0x9a2:
		return "el TPM no autoriza la clave del dispositivo (no corresponde a este secreto)";
	}
	if ((rc & 0x0bf) == 0x084)
		return "la licencia no es para este dispositivo o sus reglas han sido modificadas";
	return "el TPM rechaza la operación";
}

/* -- Copias desde y hacia el espacio de usuario ------------------------------ */
static int blob_de_usuario(const struct signet_blob *b, struct sl_blob *s)
{
	if (b->len < 2 || b->len > SL_MAX_BLOB)
		return -EINVAL;
	if (copy_from_user(s->datos, u64_to_user_ptr(b->ptr), b->len))
		return -EFAULT;
	s->n = (u16)b->len;
	return 0;
}

static int blob_a_usuario(struct signet_blob *b, const struct sl_blob *s)
{
	if (b->cap < s->n)
		return -ENOSPC;
	if (copy_to_user(u64_to_user_ptr(b->ptr), s->datos, s->n))
		return -EFAULT;
	b->len = s->n;
	return 0;
}

/* -- Arranque: aprovisionar, cargar, cerrar; convertir y revocar ------------ */
static int comprobar_mok(struct signet_fd *f, struct sl_tpm *t, struct tpm_chip *chip);

static long op_aprovisionar(struct signet_fd *f, void __user *arg)
{
	struct signet_aprovisionar a;
	struct sl_blob *b;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	struct sl_pcrs fijos, fase;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	b = kcalloc(10, sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	mutex_lock(&global);
	if (cerrado) {
		motivo(f, "la fase de arranque ya está cerrada: hay que reiniciar");
		rc = -EPERM;
		goto fin;
	}
	if (medidas_incompletas) {
		motivo(f, "no se aprovisiona: las medidas de este arranque están incompletas y no "
		       "se repetirían; hay que reiniciar");
		rc = -EAGAIN;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	rc = comprobar_mok(f, t, chip);
	if (rc) {
		tpm_cerrar(t, chip);
		rc = rc == -ENOMEM ? rc : -EPERM;
		goto fin;
	}
	signet_pcrs_fijos(&fijos);
	signet_pcrs_fase(&fase);
	/* D y K se crean apuntando el PCR de fase (enter-initrd de esta UKI): así
	 * otro dispositivo puede comprobar que son claves de Signet (SPEC 13.2). */
	rc = sl_aprovisionar(t, &fase, &fijos, secreto, &base, &b[0], &b[1], &b[2], &b[3],
			     &b[4], &b[5], &b[6]);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "aprovisionar: %s (0x%lx)", explicar_tpm(rc), rc);
		rc = -EIO;
		goto fin;
	}
	secreto_cargado = true;
	version_actual = 0;
	rc = blob_a_usuario(&a.d_pub, &b[0]) ?: blob_a_usuario(&a.d_priv, &b[1]) ?:
	     blob_a_usuario(&a.k_pub, &b[2]) ?: blob_a_usuario(&a.k_priv, &b[3]) ?:
	     blob_a_usuario(&a.o_pub, &b[4]) ?: blob_a_usuario(&a.o_priv, &b[5]) ?:
	     blob_a_usuario(&a.d_crea, &b[6]) ?: blob_a_usuario(&a.d_ticket, &b[7]) ?:
	     blob_a_usuario(&a.k_crea, &b[8]) ?: blob_a_usuario(&a.k_ticket, &b[9]);
	if (!rc && copy_to_user(arg, &a, sizeof(a)))
		rc = -EFAULT;
	if (!rc)
		motivo(f, "dispositivo aprovisionado; falta cerrar la fase");
fin:
	mutex_unlock(&global);
	kfree(b);
	return rc;
}

static int bytes_de_usuario(const struct signet_blob *b, u8 *dst, size_t n)
{
	if (b->len != n)
		return -EINVAL;
	return copy_from_user(dst, u64_to_user_ptr(b->ptr), n) ? -EFAULT : 0;
}

static long op_cargar(struct signet_fd *f, void __user *arg)
{
	struct signet_cargar a;
	struct sl_aprobacion_local al;
	u8 buf[SL_TAM_LOCAL];
	struct sl_blob *b;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	struct sl_pcrs fase, fijos;
	u64 base_leida;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	if (bytes_de_usuario(&a.local, buf, sizeof(buf)) ||
	    sl_leer_local(buf, sizeof(buf), &al)) {
		motivo(f, "la aprobación local no es válida");
		return -EINVAL;
	}
	b = kcalloc(4, sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	rc = blob_de_usuario(&a.k_pub, &b[0]) ?: blob_de_usuario(&a.k_priv, &b[1]) ?:
	     blob_de_usuario(&a.o_pub, &b[2]) ?: blob_de_usuario(&a.o_priv, &b[3]);
	if (rc)
		goto libre;
	mutex_lock(&global);
	if (cerrado) {
		motivo(f, "la fase de arranque ya está cerrada: hay que reiniciar");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	signet_pcrs_fase(&fase);
	signet_pcrs_fijos(&fijos);
	rc = sl_desprecintar(t, &fase, &fijos, &al, &b[0], &b[1], &b[2], &b[3],
			     secreto, &base_leida);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "cargar el secreto: %s (0x%lx)%s", explicar_tpm(rc), rc,
		       medidas_incompletas ? "; además, este arranque no tiene medidas completas: reinicia" : "");
		rc = -EACCES;
		goto fin;
	}
	base = base_leida;
	version_actual = (u32)(al.umbral - base);
	secreto_cargado = true;
	motivo(f, "secreto cargado con la aprobación de la versión %u; falta cerrar la fase",
	       version_actual);
fin:
	mutex_unlock(&global);
libre:
	kfree(b);
	return rc;
}

/* Una variable de Secure Boot tal como la tiene ahora el firmware (servicios de
 * tiempo de ejecución). Sin la variable: n = 0. */
static int leer_efi(efi_char16_t *nombre, efi_guid_t guid, u8 **datos, unsigned long *n)
{
	efi_status_t st;
	u32 atributos;
	int rc;

	*datos = NULL;
	*n = 0;
	if (!efi_rt_services_supported(EFI_RT_SUPPORTED_GET_VARIABLE))
		return -EOPNOTSUPP;
	rc = efivar_lock();
	if (rc)
		return rc;
	st = efivar_get_variable(nombre, &guid, &atributos, n, NULL);
	if (st == EFI_NOT_FOUND) {
		*n = 0;
		rc = 0;
	} else if (st != EFI_BUFFER_TOO_SMALL) {
		rc = -EIO;
	} else {
		*datos = kvmalloc(*n, GFP_KERNEL);
		rc = !*datos ? -ENOMEM :
		     efivar_get_variable(nombre, &guid, &atributos, n, *datos) ? -EIO : 0;
	}
	efivar_unlock();
	return rc;
}

static int leer_variable(int i, u8 **datos, unsigned long *n)
{
	static efi_char16_t *const nombres[SL_VARS_SB] = { L"PK", L"KEK", L"db", L"dbx" };

	return leer_efi(nombres[i], i == SL_VAR_PK || i == SL_VAR_KEK ? EFI_GLOBAL_VARIABLE_GUID :
			EFI_IMAGE_SECURITY_DATABASE_GUID, datos, n);
}

/*
 * La lista MOK al aprovisionar (SPEC 10.4). Quien tiene la clave de una MOK
 * puede firmar un módulo que lea la memoria del kernel; con una MOK del usuario
 * inscrita después, el PCR 14 cambia y S no sale, pero si ya estaba al
 * aprovisionar, quedaría sellada con ella. shim mide en el PCR 14 («MokList»)
 * lo mismo que copia en MokListRT (MokListRT1, ... si no cabe): sus
 * certificados de proveedor y después las MOK. Se comprueba que el registro da
 * el PCR 14 real, que MokListRT es lo medido, y que solo hay certificados de la
 * fundación o de proveedores de shim conocidos (signet_shim.h).
 */
static int comprobar_mok(struct signet_fd *f, struct sl_tpm *t, struct tpm_chip *chip)
{
	static const u8 cero[32];
	const u8 *reg = chip->log.bios_event_log;
	size_t nreg = reg ? (const u8 *)chip->log.bios_event_log_end - reg : 0;
	u8 p14[32], repetido[32], medido[32], h[32], ajeno[32];
	u8 (*permitidos)[32] = NULL;
	u8 *lista = NULL, *trozo;
	size_t nlista = 0, np = 0, i;
	unsigned long n;
	int rc, k;

	rc = sl_leer_pcr(t, 14, p14);
	if (rc) {
		motivo(f, "no se ha podido leer el PCR 14 (%s)", explicar_tpm(rc));
		return -EIO;
	}
	if (!nreg || sl_registro_pcr(reg, nreg, 14, NULL, repetido, NULL) ||
	    memcmp(repetido, p14, 32)) {
		motivo(f, nreg ? "el registro de eventos del firmware no da el PCR 14 real" :
		       "el kernel no tiene el registro de eventos del firmware");
		return -EBADMSG;
	}
	rc = sl_registro_ipl(reg, nreg, 14, "MokList", medido);
	if (rc == -ENOENT && !memcmp(p14, cero, 32))
		return 0;		/* sin shim: no hay MOK */
	if (rc) {
		motivo(f, "el registro no tiene una medida clara de la lista MOK de shim");
		return -EBADMSG;
	}
	for (k = 0; k < 10; k++) {
		efi_char16_t nombre[11] = { 'M', 'o', 'k', 'L', 'i', 's', 't', 'R', 'T' };

		if (k)
			nombre[9] = '0' + k;	/* MokListRT, MokListRT1, ... */
		rc = leer_efi(nombre, EFI_SHIM_LOCK_GUID, &trozo, &n);
		if (rc || !n) {
			kvfree(trozo);
			break;
		}
		lista = kvrealloc(lista, nlista + n, GFP_KERNEL);
		if (!lista) {
			kvfree(trozo);
			return -ENOMEM;
		}
		memcpy(lista + nlista, trozo, n);
		nlista += n;
		kvfree(trozo);
	}
	if (rc) {
		motivo(f, "no se ha podido leer MokListRT");
		goto fin;
	}
	sl_sha256(lista ? lista : cero, nlista, h);
	if (memcmp(h, medido, 32)) {
		motivo(f, "MokListRT no es la lista MOK que midió shim");
		rc = -EBADMSG;
		goto fin;
	}
	permitidos = kmalloc_array(ARRAY_SIZE(signet_fundacion) + ARRAY_SIZE(signet_shim),
				   32, GFP_KERNEL);
	if (!permitidos) {
		rc = -ENOMEM;
		goto fin;
	}
	for (i = 0; i < ARRAY_SIZE(signet_fundacion); i++)
		sl_sha256(signet_fundacion[i].p, signet_fundacion[i].n, permitidos[np++]);
	for (i = 0; i < ARRAY_SIZE(signet_shim); i++)
		memcpy(permitidos[np++], signet_shim[i], 32);
	rc = sl_mok_comprobar(lista, nlista, (const u8 (*)[32])permitidos, np, ajeno);
	if (rc == -EPERM)
		motivo(f, "no se aprovisiona: la lista MOK tiene una clave que no es de la fundación "
		       "(SHA-256 %*phN): podría firmar un módulo que lea S", 6, ajeno);
	else if (rc)
		motivo(f, "la lista MOK no se entiende");
fin:
	kfree(permitidos);
	kvfree(lista);
	return rc;
}

static long op_resellar(struct signet_fd *f, void __user *arg)
{
	struct signet_resellar a;
	struct sl_blob *b;		/* k_pub, o_pub, nuevo_pub, nuevo_priv */
	struct sl_var_sb medidas[SL_VARS_SB], nuevas[SL_VARS_SB] = { 0 };
	u8 *ahora[SL_VARS_SB] = { 0 };
	struct tpm_chip *chip;
	struct sl_tpm *t;
	u8 p7[32], p14[32], repetido[32], previsto[32], nombre_k[34];
	u8 pol[32], pol_o[32];
	char cambios[32] = "";
	const u8 *reg;
	size_t nreg;
	int i;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	b = kcalloc(4, sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	rc = blob_de_usuario(&a.k_pub, &b[0]) ?: blob_de_usuario(&a.o_pub, &b[1]);
	if (rc || sl_nombre_de_publica(&b[0], nombre_k) ||
	    sl_politica_de_publica(&b[1], pol_o)) {
		motivo(f, "petición mal formada");
		rc = rc ?: -EINVAL;
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado: no se puede volver a sellar");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	reg = chip->log.bios_event_log;
	nreg = reg ? (const u8 *)chip->log.bios_event_log_end - reg : 0;
	rc = sl_leer_pcr(t, 7, p7) ?: sl_leer_pcr(t, 14, p14);
	if (rc) {
		motivo(f, "no se han podido leer los PCR (%s)", explicar_tpm(rc));
		goto cerrar;
	}
	/* 1. El registro del firmware tiene que dar el PCR 7 real. */
	if (!nreg || sl_registro_pcr(reg, nreg, 7, NULL, repetido, medidas) ||
	    memcmp(repetido, p7, 32)) {
		motivo(f, nreg ? "el registro de eventos del firmware no da el PCR 7 real" :
		       "el kernel no tiene el registro de eventos del firmware");
		rc = -EBADMSG;
		goto cerrar;
	}
	/* 2. El cálculo de la política, con los PCR de ahora, tiene que dar la de O. */
	sl_politica_o(nombre_k, p7, p14, pol);
	if (memcmp(pol, pol_o, 32)) {
		motivo(f, "ese O no es de este dispositivo o no está sellado a estos PCR 7 y 14");
		rc = -EINVAL;
		goto cerrar;
	}
	/* 3. PK, KEK, db y dbx de ahora, del firmware: ¿cuáles han cambiado? (Solo
	 *    las que se midieron: si una no estaba en el registro, no se puede
	 *    prever.) */
	for (i = 0; i < SL_VARS_SB; i++) {
		unsigned long n;

		rc = leer_variable(i, &ahora[i], &n);
		if (rc) {
			motivo(f, "no se ha podido leer %s del firmware (%ld)", sl_nombres_sb[i], rc);
			goto cerrar;
		}
		if (medidas[i].datos && (n != medidas[i].n ||
					 memcmp(ahora[i], medidas[i].datos, n))) {
			nuevas[i].datos = ahora[i] ? ahora[i] : (const u8 *)"";
			nuevas[i].n = n;
			strlcat(cambios, cambios[0] ? ", " : "", sizeof(cambios));
			strlcat(cambios, sl_nombres_sb[i], sizeof(cambios));
		}
	}
	if (!cambios[0]) {
		motivo(f, "PK, KEK, db y dbx no han cambiado desde el arranque: no hace falta "
		       "volver a sellar");
		a.nuevo_pub.len = a.nuevo_priv.len = 0;
		rc = copy_to_user(arg, &a, sizeof(a)) ? -EFAULT : 0;
		goto cerrar;
	}
	/* 4. PCR 7 previsto y otro O sellado para él. */
	rc = sl_registro_pcr(reg, nreg, 7, nuevas, previsto, NULL);
	if (!rc) {
		sl_politica_o(nombre_k, previsto, p14, pol);
		rc = sl_sellar_o(t, secreto, base, pol, &b[2], &b[3]);
	}
	if (rc) {
		motivo(f, "no se ha podido volver a sellar: %s (0x%lx)", explicar_tpm(rc), rc);
		goto cerrar;
	}
	rc = blob_a_usuario(&a.nuevo_pub, &b[2]) ?: blob_a_usuario(&a.nuevo_priv, &b[3]);
	if (!rc && copy_to_user(arg, &a, sizeof(a)))
		rc = -EFAULT;
	if (!rc)
		motivo(f, "S sellado de nuevo para el PCR 7 que habrá (cambian: %s; previsto: %*phN)",
		       cambios, 8, previsto);
cerrar:
	tpm_cerrar(t, chip);
fin:
	mutex_unlock(&global);
libre:
	for (i = 0; i < SL_VARS_SB; i++)
		kvfree(ahora[i]);
	kfree_sensitive(b);
	return rc;
}

/* -- Autoaprobación de UKI ------------------------------------------------------ */
#define MAX_UKI		(512u << 20)

/* Comprueba la firma PKCS#7 de la UKI: hecha por la fundación y sobre su hash. */
static int ver_hash_firmado(void *ctx, const void *datos, size_t n, size_t cab)
{
	const u8 *hash;

	/* El kernel da el contenido sin su cabecera ASN.1 (como en mscode_parse,
	 * hay que volver a ponerla para leer la SEQUENCE entera). */
	if (sl_uki_hash_firmado((const u8 *)datos - cab, n + cab, &hash))
		return -EBADMSG;
	return memcmp(hash, ctx, 32) ? -EKEYREJECTED : 0;
}

static int firma_de_fundacion(const struct sl_uki *u)
{
	struct key *anillo;
	key_ref_t r;
	int i, rc;

	anillo = keyring_alloc(".signet_fundacion", GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
			       current_cred(), KEY_POS_ALL | KEY_USR_VIEW,
			       KEY_ALLOC_NOT_IN_QUOTA, NULL, NULL);
	if (IS_ERR(anillo))
		return PTR_ERR(anillo);
	for (i = 0; i < ARRAY_SIZE(signet_fundacion); i++) {
		r = key_create_or_update(make_key_ref(anillo, true), "asymmetric", NULL,
					 signet_fundacion[i].p, signet_fundacion[i].n,
					 KEY_POS_ALL | KEY_USR_VIEW, KEY_ALLOC_NOT_IN_QUOTA);
		if (!IS_ERR(r))
			key_ref_put(r);
	}
	rc = verify_pkcs7_signature(NULL, 0, u->firma, u->nfirma, anillo,
				    VERIFYING_KEXEC_PE_SIGNATURE, ver_hash_firmado,
				    (void *)u->authenticode);
	key_revoke(anillo);
	key_put(anillo);
	return rc;
}

static long op_aprobar_uki(struct signet_fd *f, void __user *arg)
{
	struct signet_aprobar_uki a;
	struct sl_aprobacion_local al;
	struct sl_uki u;
	struct sl_blob *b;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	struct sl_pcrs fase;
	u8 buf[SL_TAM_LOCAL];
	u8 *pe = NULL;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	if (!a.tam_uki || a.tam_uki > MAX_UKI || a.local.cap < SL_TAM_LOCAL) {
		motivo(f, "petición mal formada");
		return -EINVAL;
	}
	b = kcalloc(2, sizeof(*b), GFP_KERNEL);
	pe = vmalloc(a.tam_uki);
	rc = !b || !pe ? -ENOMEM : blob_de_usuario(&a.k_pub, &b[0]) ?:
	     blob_de_usuario(&a.k_priv, &b[1]) ?:
	     copy_from_user(pe, u64_to_user_ptr(a.uki), a.tam_uki) ? -EFAULT : 0;
	if (rc)
		goto libre;
	if (sl_uki_examinar(pe, a.tam_uki, &u)) {
		motivo(f, "no es una UKI que se pueda aprobar (PE32+ firmada, con sección .signet "
		       "y sin perfiles)");
		rc = -EINVAL;
		goto libre;
	}
	rc = firma_de_fundacion(&u);
	if (rc) {
		motivo(f, "la UKI no está firmada por la fundación (%ld)", rc);
		rc = -EKEYREJECTED;
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado: no se puede aprobar nada");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	signet_pcrs_fase(&fase);
	rc = sl_aprobar_local(t, &fase, secreto, base, u.pcr11, u.version, &b[0], &b[1], &al);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "no se ha podido firmar la aprobación local: %s (0x%lx)",
		       explicar_tpm(rc), rc);
		rc = -EACCES;
		goto fin;
	}
	sl_escribir_local(&al, buf);
	a.local.len = SL_TAM_LOCAL;
	if (copy_to_user(u64_to_user_ptr(a.local.ptr), buf, SL_TAM_LOCAL) ||
	    copy_to_user(arg, &a, sizeof(a)))
		rc = -EFAULT;
	else
		motivo(f, "UKI v%u aprobada por el propio dispositivo (firma de la fundación; "
		       "PCR 11: %*phN)", u.version, 8, u.pcr11);
fin:
	mutex_unlock(&global);
libre:
	vfree(pe);
	kfree(b);
	return rc;
}

static long op_intermedios(struct signet_fd *f, void __user *arg)
{
	struct signet_blob b;
	u8 *nuevo;
	int n;

	if (copy_from_user(&b, arg, sizeof(b)))
		return -EFAULT;
	if (!b.len || b.len > TAM_INTERMEDIOS) {
		motivo(f, "intermedios: tamaño no válido");
		return -EINVAL;
	}
	nuevo = kmalloc(b.len, GFP_KERNEL);
	if (!nuevo)
		return -ENOMEM;
	if (copy_from_user(nuevo, u64_to_user_ptr(b.ptr), b.len)) {
		kfree(nuevo);
		return -EFAULT;
	}
	mutex_lock(&global);
	kfree(intermedios);
	intermedios = nuevo;
	n = sl_partir_der(nuevo, b.len, intermedios_der, SL_MAX_CADENA);
	nintermedios = n;
	mutex_unlock(&global);
	motivo(f, "%d intermedios de la EK desde disco", n);
	return 0;
}

static int pin_necesario(struct signet_fd *f, struct sl_tpm *t);

/* -- Emparejamiento (SPEC 13.2 y 13.3) ------------------------------------------ */
/*
 * El reto que pone esta llave, con la EK de B y el nombre de K_B, y un MAC con
 * S: así la llave solo acepta retos que puso ella, aunque pasen por el disco
 * y se reinicie entre medias (si root pudiera poner el suyo, sabría el nonce y
 * la prueba de que K_B está en el TPM de B no valdría nada).
 */
struct reto_firmado {
	struct sl_reto r;
	u8 ek_xy[64];
	u8 nombre_k[34];
	u8 mac[32];
} __packed;

static void mac_reto(const struct reto_firmado *rf, u8 mac[32])
{
	u8 b[11 + sizeof(*rf) - 32];

	memcpy(b, "signet-reto", 11);
	memcpy(b + 11, rf, sizeof(*rf) - 32);
	sl_hmac_sha256(secreto, SL_TAM_SECRETO, b, sizeof(b), mac);
}

static int blob_a_usuario_bytes(struct signet_blob *b, const void *d, size_t n)
{
	if (b->cap < n)
		return -ENOSPC;
	if (copy_to_user(u64_to_user_ptr(b->ptr), d, n))
		return -EFAULT;
	b->len = (u32)n;
	return 0;
}

static void *leer_de_usuario(const struct signet_blob *b, size_t max)
{
	void *d;

	if (!b->len || b->len > max)
		return ERR_PTR(-EINVAL);
	d = kvmalloc(b->len, GFP_KERNEL);
	if (!d)
		return ERR_PTR(-ENOMEM);
	if (copy_from_user(d, u64_to_user_ptr(b->ptr), b->len)) {
		kvfree(d);
		return ERR_PTR(-EFAULT);
	}
	return d;
}

static long op_revocaciones(struct signet_fd *f, void __user *arg)
{
	struct signet_blob b;
	struct sl_lista l;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	u8 *buf;
	long rc;

	if (copy_from_user(&b, arg, sizeof(b)))
		return -EFAULT;
	buf = leer_de_usuario(&b, SL_TAM_LISTA(SL_MAX_REVOCADOS));
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	rc = sl_leer_lista(buf, b.len, &l);
	if (rc) {
		motivo(f, "%s", explicar_tpm(rc));
		kvfree(buf);
		return -EINVAL;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto fin;
	}
	if (hay_lista && l.version < lista.version) {
		motivo(f, "%s", explicar_tpm(SL_E_LISTA_VIEJA));
		rc = -ESTALE;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	rc = sl_aceptar_lista(t, secreto, &signet_tienda, &l);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "%s", explicar_tpm(rc));
		rc = rc == SL_E_LISTA_VIEJA ? -ESTALE : -EKEYREJECTED;
		goto fin;
	}
	kvfree(lista_buf);		/* la nueva sustituye a la anterior */
	lista_buf = buf;
	lista = l;
	hay_lista = true;
	buf = NULL;
	motivo(f, "lista de revocaciones n.º %u aceptada (%u dispositivos revocados)",
	       lista.version, lista.n);
fin:
	mutex_unlock(&global);
	kvfree(buf);
	return rc;
}

/* Con `global` tomado: ni este dispositivo ni el otro (o NULL) revocados. */
static noinline int revocaciones(struct signet_fd *f, struct sl_tpm *t,
			const struct sl_blob *propio, const struct sl_blob *otro)
{
	u8 a[8], b[8];
	int rc;

	if (sl_id_binario(propio, a) || (otro && sl_id_binario(otro, b)))
		return -EINVAL;
	rc = sl_comprobar_revocaciones(t, secreto, hay_lista ? &lista : NULL, a,
				       otro ? b : NULL);
	if (rc)
		motivo(f, "%s", explicar_tpm(rc));
	return rc;
}

static long op_identidad(struct signet_fd *f, void __user *arg)
{
	struct signet_blob b;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	size_t n;
	long rc;

	if (copy_from_user(&b, arg, sizeof(b)))
		return -EFAULT;
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		motivo(f, "no hay TPM");
		return PTR_ERR(t);
	}
	rc = sl_exportar_ek(t, t->certs, sizeof(t->certs), &n);
	if (!rc)
		rc = blob_a_usuario_bytes(&b, t->certs, n);
	tpm_cerrar(t, chip);
	if (!rc && copy_to_user(arg, &b, sizeof(b)))
		rc = -EFAULT;
	motivo(f, rc ? "no se ha podido leer el certificado de la EK" :
	       "certificado de la EK y su cadena (%u bytes)", b.len);
	return rc;
}

static long op_reto(struct signet_fd *f, void __user *arg)
{
	struct signet_reto a;
	struct reto_firmado *rf = NULL;
	struct sl_der der[SL_MAX_CADENA * 2 + 1];
	struct sl_blob *kb = NULL;
	u8 *ident = NULL;
	int k, i;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	ident = leer_de_usuario(&a.identidad_b, SL_TAM_CERTS);
	if (IS_ERR(ident))
		return PTR_ERR(ident);
	kb = kzalloc(sizeof(*kb), GFP_KERNEL);
	rf = kzalloc(sizeof(*rf), GFP_KERNEL);
	rc = !kb || !rf ? -ENOMEM : blob_de_usuario(&a.k_pub_b, kb);
	if (rc)
		goto libre;
	/* La EK de B, con su cadena (y los intermedios de disco de esta llave). */
	k = sl_partir_der(ident, a.identidad_b.len, der, SL_MAX_CADENA + 1);
	for (i = 0; i < nintermedios && k < ARRAY_SIZE(der); i++)
		der[k++] = intermedios_der[i];
	if (k < 1 || sl_verificar_ek(&der[0], der + 1, k - 1, rf->ek_xy)) {
		motivo(f, "la EK del otro dispositivo no es de un fabricante de TPM de confianza");
		rc = -EKEYREJECTED;
		goto libre;
	}
	if (sl_nombre_de_publica(kb, rf->nombre_k) || sl_reto(rf->ek_xy, kb, &rf->r)) {
		motivo(f, "no se ha podido poner el reto");
		rc = -EINVAL;
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		mutex_unlock(&global);
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto libre;
	}
	mac_reto(rf, rf->mac);
	mutex_unlock(&global);
	rc = blob_a_usuario_bytes(&a.reto, rf, sizeof(*rf));
	if (!rc && copy_to_user(arg, &a, sizeof(a)))
		rc = -EFAULT;
	if (!rc)
		motivo(f, "EK del otro dispositivo comprobada; reto puesto");
libre:
	kfree_sensitive(rf);
	kfree(kb);
	if (!IS_ERR_OR_NULL(ident))
		kvfree(ident);
	return rc;
}

static long op_atestar(struct signet_fd *f, void __user *arg)
{
	struct signet_atestar a;
	struct reto_firmado *rf = NULL;
	struct sl_atestacion *at = NULL;
	struct sl_blob *b;	/* k_pub, k_priv, d_pub, d_priv, crea[4] */
	struct tpm_chip *chip;
	struct sl_tpm *t;
	u8 datos[32];
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	BUILD_BUG_ON(sizeof(struct reto_firmado) != SIGNET_TAM_RETO);
	BUILD_BUG_ON(sizeof(struct sl_atestacion) != SIGNET_TAM_ATESTACION);
	b = kcalloc(8, sizeof(*b), GFP_KERNEL);
	rf = kzalloc(sizeof(*rf), GFP_KERNEL);
	at = kzalloc(sizeof(*at), GFP_KERNEL);
	rc = !b || !rf || !at ? -ENOMEM :
	     a.reto.len != sizeof(*rf) ? -EINVAL :
	     copy_from_user(rf, u64_to_user_ptr(a.reto.ptr), sizeof(*rf)) ? -EFAULT :
	     blob_de_usuario(&a.k_pub, &b[0]) ?: blob_de_usuario(&a.k_priv, &b[1]) ?:
	     blob_de_usuario(&a.d_pub, &b[2]) ?: blob_de_usuario(&a.d_priv, &b[3]) ?:
	     blob_de_usuario(&a.d_crea, &b[4]) ?: blob_de_usuario(&a.d_ticket, &b[5]) ?:
	     blob_de_usuario(&a.k_crea, &b[6]) ?: blob_de_usuario(&a.k_ticket, &b[7]);
	if (rc) {
		motivo(f, "petición mal formada");
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	if (revocaciones(f, t, &b[2], NULL)) {
		tpm_cerrar(t, chip);
		rc = -EKEYREVOKED;
		goto fin;
	}
	/* El nivel es el de verdad de este módulo, no el que diga nadie. Quien
	 * recibe atestigua solo para el que acaba de comprobar. */
	if (a.para_otro) {
		char id[17];

		if (!f->hay_par || time_after(jiffies, f->par_hasta) ||
		    sl_id_dispositivo(&b[2], id)) {
			tpm_cerrar(t, chip);
			motivo(f, "primero hay que comprobar a quien envía (COMPROBAR)");
			rc = -EPERM;
			goto fin;
		}
		sl_datos_atestacion_ids(rf->r.nonce, nivel_efectivo(), id, f->par_id, datos);
		f->hay_par = false;			/* una sola vez */
	} else {
		sl_datos_atestacion(rf->r.nonce, nivel_efectivo(), &b[2], NULL, datos);
	}
	rc = sl_atestar(t, secreto, &b[0], &b[1], &b[2], &b[3], &b[4], &rf->r, datos, at);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "atestar: %s (0x%lx)", explicar_tpm(rc), rc);
		rc = -EIO;
		goto fin;
	}
	rc = blob_a_usuario_bytes(&a.atestacion, at, sizeof(*at));
	if (!rc && copy_to_user(arg, &a, sizeof(a)))
		rc = -EFAULT;
	if (!rc)
		motivo(f, "atestación de este dispositivo (nivel %s)%s",
		       nivel_efectivo() == SIGNET_NIVEL_N2 ? "N2" : "N3",
		       a.para_otro ? ", solo para el dispositivo comprobado" : "");
fin:
	mutex_unlock(&global);
libre:
	kfree(at);
	kfree(rf);
	kfree(b);
	return rc;
}

/*
 * COMPROBAR: quien va a recibir comprueba a quien envía (su atestación para un
 * reto de este dispositivo), y que ninguno de los dos está revocado. Lo apunta
 * en el descriptor: ATESTAR con para_otro atestigua solo para él.
 */
static noinline long op_comprobar(struct signet_fd *f, void __user *arg)
{
	struct signet_comprobar a;
	struct reto_firmado *rf = NULL;
	struct sl_atestacion *at = NULL;
	struct sl_blob *b = NULL;	/* k_pub_o, d_pub_o, d_crea_o, k_crea_o, d_pub */
	u8 (*validos)[32] = NULL;
	u8 *apr = NULL, mac[32], nombre[34], datos[32];
	struct tpm_chip *chip;
	struct sl_tpm *t;
	struct sl_pcrs fase;
	char id[17];
	int nvalidos;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	f->hay_par = false;
	if (a.reto.len != sizeof(*rf) || a.atestacion.len != sizeof(*at)) {
		motivo(f, "petición mal formada");
		return -EINVAL;
	}
	b = kcalloc(5, sizeof(*b), GFP_KERNEL);
	rf = kzalloc(sizeof(*rf), GFP_KERNEL);
	at = kzalloc(sizeof(*at), GFP_KERNEL);
	validos = kcalloc(32, 32, GFP_KERNEL);
	apr = leer_de_usuario(&a.aprobaciones, 32 * SL_TAM_APROBACION);
	rc = !b || !rf || !at || !validos ? -ENOMEM : IS_ERR(apr) ? PTR_ERR(apr) :
	     copy_from_user(rf, u64_to_user_ptr(a.reto.ptr), sizeof(*rf)) ||
	     copy_from_user(at, u64_to_user_ptr(a.atestacion.ptr), sizeof(*at)) ? -EFAULT :
	     blob_de_usuario(&a.k_pub_o, &b[0]) ?: blob_de_usuario(&a.d_pub_o, &b[1]) ?:
	     blob_de_usuario(&a.d_crea_o, &b[2]) ?: blob_de_usuario(&a.k_crea_o, &b[3]) ?:
	     blob_de_usuario(&a.d_pub, &b[4]);
	if (rc) {
		motivo(f, "petición mal formada");
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto fin;
	}
	/* 1. El reto es de este dispositivo y para esa K. */
	mac_reto(rf, mac);
	if (crypto_memneq(mac, rf->mac, 32) || sl_nombre_de_publica(&b[0], nombre) ||
	    crypto_memneq(nombre, rf->nombre_k, 34)) {
		motivo(f, "ese reto no lo ha puesto este dispositivo, o no es para esa K");
		rc = -EKEYREJECTED;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	/* 2. Su atestación (de quien envía: sin destinatario). */
	signet_pcrs_fase(&fase);
	nvalidos = sl_estados_aprobados(t, &signet_autoridad, apr, a.aprobaciones.len,
					validos, 32);
	sl_datos_atestacion(rf->r.nonce, a.nivel_o, &b[1], NULL, datos);
	rc = sl_comprobar_atestacion(t, &rf->r, &b[0], &b[1], &b[2], &b[3], &fase,
				     (const u8 (*)[32])validos, nvalidos, datos, at);
	if (rc) {
		tpm_cerrar(t, chip);
		motivo(f, "%s", explicar_tpm(rc));
		rc = -EKEYREJECTED;
		goto fin;
	}
	/* 3. Ni él ni este dispositivo están revocados. */
	rc = revocaciones(f, t, &b[4], &b[1]);
	tpm_cerrar(t, chip);
	if (rc) {
		rc = -EKEYREVOKED;
		goto fin;
	}
	if (sl_id_dispositivo(&b[1], id)) {
		rc = -EINVAL;
		goto fin;
	}
	memcpy(f->par_id, id, sizeof(id));
	f->par_hasta = jiffies + 60 * HZ;
	f->hay_par = true;
	motivo(f, "quien envía (%s) es un dispositivo Signet (nivel %s) y no está revocado",
	       id, a.nivel_o == SIGNET_NIVEL_N2 ? "N2" : a.nivel_o == SIGNET_NIVEL_N1 ? "N1" : "N3");
fin:
	mutex_unlock(&global);
libre:
	if (!IS_ERR_OR_NULL(apr))
		kvfree(apr);
	kfree(validos);
	kfree(at);
	kfree(rf);
	kfree(b);
	return rc;
}

/* COPIAR, o TRANSFERIR si `transferir`: la comprobación del otro es la misma. */
static long op_copiar(struct signet_fd *f, void __user *arg, bool transferir)
{
	struct signet_transferir ta = { 0 };
	struct signet_copiar a;
	size_t ncopia = SL_TAM_COPIA;
	struct sl_blob *kb = NULL;
	struct reto_firmado *rf = NULL;
	struct sl_atestacion *at = NULL;
	struct sl_blob *b = NULL;	/* k_pub_b, d_pub_b, d_crea_b, k_crea_b, d_pub, d_priv */
	u8 (*validos)[32] = NULL;
	u8 *apr = NULL, reglas[SIGNET_TAM_REGLAS];
	u8 mac[32], nombre[34], datos[32];
	struct { u8 lic[512]; u8 copia[SL_TAM_PRESTAMO]; u8 registro[SL_TAM_REGISTRO]; } *buf = NULL;
	u8 *lic, *copia, *registro;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	struct sl_pcrs fase;
	int nvalidos;
	long rc;

	if (transferir ? copy_from_user(&ta, arg, sizeof(ta)) : copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	if (transferir)
		a = ta.c;
	if (a.reto.len != sizeof(*rf) || a.atestacion.len != sizeof(*at) ||
	    a.licencia.len > 512 || a.reglas.len != SIGNET_TAM_REGLAS ||
	    a.copia.cap < (transferir ? SL_TAM_PRESTAMO : SL_TAM_COPIA)) {
		motivo(f, "petición mal formada");
		return -EINVAL;
	}
	b = kcalloc(6, sizeof(*b), GFP_KERNEL);
	rf = kzalloc(sizeof(*rf), GFP_KERNEL);
	at = kzalloc(sizeof(*at), GFP_KERNEL);
	validos = kcalloc(32, 32, GFP_KERNEL);
	buf = kzalloc(sizeof(*buf), GFP_KERNEL);
	lic = buf ? buf->lic : NULL;
	copia = buf ? buf->copia : NULL;
	registro = buf ? buf->registro : NULL;
	apr = leer_de_usuario(&a.aprobaciones, 32 * SL_TAM_APROBACION);
	rc = !b || !rf || !at || !validos || !buf ? -ENOMEM : IS_ERR(apr) ? PTR_ERR(apr) :
	     copy_from_user(rf, u64_to_user_ptr(a.reto.ptr), sizeof(*rf)) ||
	     copy_from_user(at, u64_to_user_ptr(a.atestacion.ptr), sizeof(*at)) ||
	     copy_from_user(lic, u64_to_user_ptr(a.licencia.ptr), a.licencia.len) ||
	     copy_from_user(reglas, u64_to_user_ptr(a.reglas.ptr), SIGNET_TAM_REGLAS) ? -EFAULT :
	     blob_de_usuario(&a.k_pub_b, &b[0]) ?: blob_de_usuario(&a.d_pub_b, &b[1]) ?:
	     blob_de_usuario(&a.d_crea_b, &b[2]) ?: blob_de_usuario(&a.k_crea_b, &b[3]) ?:
	     blob_de_usuario(&a.d_pub, &b[4]) ?: blob_de_usuario(&a.d_priv, &b[5]);
	if (rc) {
		motivo(f, "petición mal formada");
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto fin;
	}
	/* 1. El reto es de esta llave y para esta K_B. */
	mac_reto(rf, mac);
	if (crypto_memneq(mac, rf->mac, 32) || sl_nombre_de_publica(&b[0], nombre) ||
	    crypto_memneq(nombre, rf->nombre_k, 34)) {
		motivo(f, "ese reto no lo ha puesto esta llave, o no es para esa K");
		rc = -EKEYREJECTED;
		goto fin;
	}
	/* 2. El lanzamiento no exige más de lo que es B. */
	if (reglas[5] > a.nivel_b) {
		motivo(f, "el lanzamiento exige un nivel mayor que el de B");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	/* 3. Con el PIN del dueño, si lo hay. */
	rc = pin_necesario(f, t);
	if (rc) {
		tpm_cerrar(t, chip);
		motivo(f, "hace falta el PIN del dueño (DESBLOQUEAR)");
		rc = -EACCES;
		goto fin;
	}
	/* 4. La atestación, contra los estados que aprobó la autoridad. */
	signet_pcrs_fase(&fase);
	nvalidos = sl_estados_aprobados(t, &signet_autoridad, apr, a.aprobaciones.len,
					validos, 32);
	/* B atestiguó para esta llave (la comprobó antes): su ID va en los datos. */
	sl_datos_atestacion(rf->r.nonce, a.nivel_b, &b[1], &b[4], datos);
	rc = sl_comprobar_atestacion(t, &rf->r, &b[0], &b[1], &b[2], &b[3], &fase,
				     (const u8 (*)[32])validos, nvalidos, datos, at);
	if (rc) {
		tpm_cerrar(t, chip);
		motivo(f, "%s", explicar_tpm(rc));
		rc = -EKEYREJECTED;
		goto fin;
	}
	/* 5. Ni esta llave ni el otro están revocados por la tienda. */
	if (revocaciones(f, t, &b[4], &b[1])) {
		tpm_cerrar(t, chip);
		rc = -EKEYREVOKED;
		goto fin;
	}
	/* 6. La copia, anotada en la tabla de la llave con su número de serie: la
	 *    clave de la canción no sale del kernel ni de los TPM. */
	if (transferir) {
		kb = kcalloc(2, sizeof(*kb), GFP_KERNEL);
		rc = !kb ? -ENOMEM : blob_de_usuario(&ta.k_pub, &kb[0]) ?:
		     blob_de_usuario(&ta.k_priv, &kb[1]) ?:
		     sl_transferir(t, secreto, &b[4], &b[5], &kb[0], &kb[1], lic, a.licencia.len,
				   reglas, SIGNET_TAM_REGLAS, &b[1], (int)ta.tipo, ta.duracion_ms,
				   copia, &ncopia, registro);
		kfree(kb);
	}
	else
		rc = sl_copiar_para(t, secreto, &b[4], &b[5], lic, a.licencia.len, reglas,
				    SIGNET_TAM_REGLAS, &b[1], nombre, (u8)a.nivel_b, copia);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "%s: %s", transferir ? (ta.tipo == SL_VENTA ? "vender" : "prestar") :
		       "copiar la licencia", explicar_tpm(rc));
		rc = -EIO;
		goto fin;
	}
	rc = blob_a_usuario_bytes(&a.copia, copia, ncopia);
	if (!rc && transferir)
		rc = blob_a_usuario_bytes(&ta.registro, registro, SL_TAM_REGISTRO);
	ta.c = a;
	if (!rc && (transferir ? copy_to_user(arg, &ta, sizeof(ta)) : copy_to_user(arg, &a, sizeof(a))))
		rc = -EFAULT;
	if (!rc)
		motivo(f, "%s es un dispositivo Signet (nivel %s): %s",
		       transferir ? "la otra llave" : "B",
		       a.nivel_b == SIGNET_NIVEL_N2 ? "N2" : a.nivel_b == SIGNET_NIVEL_N1 ? "N1" : "N3",
		       !transferir ? "licencia copiada para B" :
		       ta.tipo == SL_VENTA ? "vendida; aquí ya no se abre" :
		       "prestada; aquí no se abre hasta que vuelva");
fin:
	mutex_unlock(&global);
libre:
	if (!IS_ERR_OR_NULL(apr))
		kvfree(apr);
	kfree(validos);
	kfree_sensitive(buf);
	kfree(at);
	kfree(rf);
	kfree(b);
	return rc;
}

static long op_liberar(struct signet_fd *f, void __user *arg)
{
	char cod[24];
	struct signet_liberar a;
	struct sl_blob *b;	/* k_pub, k_priv, d_pub */
	u8 copia[SL_TAM_COPIA], recibo[SL_TAM_RECIBO];
	struct tpm_chip *chip;
	struct sl_tpm *t;
	long rc;

	BUILD_BUG_ON(SL_TAM_COPIA != SIGNET_TAM_COPIA);
	BUILD_BUG_ON(SL_TAM_PRESTAMO != SIGNET_TAM_PRESTAMO);
	BUILD_BUG_ON(SL_TAM_REGISTRO != SIGNET_TAM_REGISTRO);
	BUILD_BUG_ON(SL_TAM_RECIBO != SIGNET_TAM_RECIBO);
	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	b = kcalloc(3, sizeof(*b), GFP_KERNEL);
	rc = !b ? -ENOMEM : a.copia.len != SL_TAM_COPIA || a.recibo.cap < SL_TAM_RECIBO ? -EINVAL :
	     copy_from_user(copia, u64_to_user_ptr(a.copia.ptr), SL_TAM_COPIA) ? -EFAULT :
	     blob_de_usuario(&a.k_pub, &b[0]) ?: blob_de_usuario(&a.k_priv, &b[1]) ?:
	     blob_de_usuario(&a.d_pub, &b[2]);
	if (rc) {
		motivo(f, "petición mal formada");
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	rc = sl_liberar_copia(t, secreto, &b[0], &b[1], &b[2], copia, recibo);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "liberar: %s%s", explicar_tpm(rc), codigo_tpm(rc, cod));
		rc = -EIO;
		goto fin;
	}
	rc = blob_a_usuario_bytes(&a.recibo, recibo, sizeof(recibo));
	if (!rc && copy_to_user(arg, &a, sizeof(a)))
		rc = -EFAULT;
	if (!rc)
		motivo(f, "copia liberada: este dispositivo ya no la abre; recibo firmado");
fin:
	mutex_unlock(&global);
libre:
	kfree(b);
	return rc;
}

/* DESEMPAREJAR, o RECOGER si `recoger` (solo los recibos, sin desemparejar). */
static long op_desemparejar(struct signet_fd *f, void __user *arg, bool recoger)
{
	char cod[24];
	struct signet_desemparejar a;
	struct sl_blob *b;	/* d_pub_b, k_pub_b */
	u8 *recibos = NULL;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	b = kcalloc(2, sizeof(*b), GFP_KERNEL);
	if (a.recibos.len)
		recibos = leer_de_usuario(&a.recibos, SL_MAX_COPIAS * SL_TAM_RECIBO);
	rc = !b ? -ENOMEM : IS_ERR(recibos) ? PTR_ERR(recibos) :
	     blob_de_usuario(&a.d_pub_b, &b[0]) ?: blob_de_usuario(&a.k_pub_b, &b[1]);
	if (rc) {
		motivo(f, "petición mal formada");
		goto libre;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	rc = !recoger && a.sin_recibo ? pin_necesario(f, t) : 0;
	if (rc) {
		tpm_cerrar(t, chip);
		motivo(f, "hace falta el PIN del dueño (DESBLOQUEAR)");
		rc = -EACCES;
		goto fin;
	}
	if (recoger)
		rc = !recibos ? -EINVAL :
		     sl_recoger(t, secreto, &b[0], &b[1], recibos, a.recibos.len);
	else
		rc = sl_desemparejar(t, secreto, &b[0], &b[1], recibos,
				     recibos ? a.recibos.len : 0, a.sin_recibo);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "%s: %s%s", recoger ? "recoger" : "desemparejar", explicar_tpm(rc),
		       codigo_tpm(rc, cod));
		rc = -EPERM;
		goto fin;
	}
	if (recoger)
		motivo(f, "recogido con su recibo (un préstamo devuelto vuelve a abrirse aquí)");
	else
		motivo(f, "dispositivo desemparejado%s", a.sin_recibo ? " (sin recibo)" : "");
fin:
	mutex_unlock(&global);
libre:
	if (!IS_ERR_OR_NULL(recibos))
		kvfree(recibos);
	kfree(b);
	return rc;
}

/* -- PIN del dueño (SPEC 13.1) ------------------------------------------------- */
#define DESBLOQUEO	(60 * HZ)

/* Si el dueño puso PIN, este descriptor tiene que haberlo dado hace poco. */
static int pin_necesario(struct signet_fd *f, struct sl_tpm *t)
{
	int r = sl_pin_puesto(t, secreto);

	if (r < 0)
		return r;
	if (r && (!f->pin_hasta || time_after(jiffies, f->pin_hasta)))
		return SL_E_PIN;
	return 0;
}

static long op_pin(struct signet_fd *f, void __user *arg, bool poner)
{
	struct signet_pin a;
	u8 pin[SL_MAX_PIN], viejo[SL_MAX_PIN];
	struct tpm_chip *chip;
	struct sl_tpm *t;
	char cod[24];
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	if (a.pin.len > SL_MAX_PIN || a.viejo.len > SL_MAX_PIN ||
	    copy_from_user(pin, u64_to_user_ptr(a.pin.ptr), a.pin.len) ||
	    copy_from_user(viejo, u64_to_user_ptr(a.viejo.ptr), a.viejo.len)) {
		motivo(f, "petición mal formada");
		return -EINVAL;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	rc = poner ? sl_pin_poner(t, secreto, pin, a.pin.len, viejo, a.viejo.len) :
		     sl_pin_comprobar(t, secreto, pin, a.pin.len);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "%s%s", explicar_tpm(rc), codigo_tpm(rc, cod));
		rc = -EACCES;
		goto fin;
	}
	if (poner) {
		motivo(f, "PIN del dueño puesto");
	} else {
		f->pin_hasta = jiffies + DESBLOQUEO;
		motivo(f, "PIN correcto: este descriptor puede emparejar y transferir durante 60 s");
	}
fin:
	memzero_explicit(pin, sizeof(pin));
	memzero_explicit(viejo, sizeof(viejo));
	mutex_unlock(&global);
	return rc;
}

static long op_convertir(struct signet_fd *f, void __user *arg)
{
	struct signet_convertir a;
	struct sl_aprobacion ap;
	struct sl_aprobacion_local al;
	u8 buf[SL_TAM_LOCAL];
	struct sl_blob *b;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	struct sl_pcrs fase;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	BUILD_BUG_ON(SL_TAM_APROBACION > SL_TAM_LOCAL);
	if (a.aprobacion.len != SL_TAM_APROBACION ||
	    copy_from_user(buf, u64_to_user_ptr(a.aprobacion.ptr), SL_TAM_APROBACION) ||
	    sl_leer_aprobacion(buf, SL_TAM_APROBACION, &ap) || a.local.cap < SL_TAM_LOCAL) {
		motivo(f, "la aprobación no es válida");
		return -EINVAL;
	}
	b = kcalloc(2, sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	rc = blob_de_usuario(&a.k_pub, &b[0]) ?: blob_de_usuario(&a.k_priv, &b[1]);
	if (rc)
		goto libre;
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado: no se puede aprobar nada");
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	signet_pcrs_fase(&fase);
	rc = sl_convertir(t, &signet_autoridad, &fase, secreto, base, &ap, &b[0], &b[1], &al);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "aprobación rechazada: %s (0x%lx)", explicar_tpm(rc), rc);
		rc = -EACCES;
		goto fin;
	}
	sl_escribir_local(&al, buf);
	a.local.len = SL_TAM_LOCAL;
	if (copy_to_user(u64_to_user_ptr(a.local.ptr), buf, SL_TAM_LOCAL) ||
	    copy_to_user(arg, &a, sizeof(a)))
		rc = -EFAULT;
	else
		motivo(f, "aprobación de la versión %u convertida en local", ap.version);
fin:
	mutex_unlock(&global);
libre:
	kfree(b);
	return rc;
}

static long op_revocar(struct signet_fd *f, void __user *arg)
{
	struct signet_revocar a;
	struct sl_revocacion rv;
	u8 buf[SL_TAM_REVOCACION];
	struct tpm_chip *chip;
	struct sl_tpm *t;
	u64 c;
	long rc;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	if (bytes_de_usuario(&a.revocacion, buf, sizeof(buf)) ||
	    sl_leer_revocacion(buf, sizeof(buf), &rv)) {
		motivo(f, "la revocación no es válida");
		return -EINVAL;
	}
	mutex_lock(&global);
	if (!secreto_cargado) {
		motivo(f, "no hay secreto cargado: no se puede revocar");
		rc = -EPERM;
		goto fin;
	}
	/* Desde un arranque antiguo no se revoca: bloquearía la versión nueva. */
	if (version_actual < rv.hasta) {
		motivo(f, "solo se revoca desde un arranque con la versión %u o posterior "
		       "(este es de la %u)", rv.hasta, version_actual);
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	rc = sl_revocar(t, &signet_autoridad, secreto, base, &rv, &c);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "revocación rechazada: %s (0x%lx)", explicar_tpm(rc), rc);
		rc = -EACCES;
		goto fin;
	}
	motivo(f, "revocadas las versiones anteriores a la %u", rv.hasta);
fin:
	mutex_unlock(&global);
	return rc;
}

/* Comienzo del initramfs, como systemd-pcrphase: PCR 11 += "enter-initrd". */
static long op_entrar(struct signet_fd *f, bool systemd)
{
	struct tpm_chip *chip;
	struct sl_tpm *t;
	long rc;

	mutex_lock(&global);
	if (cerrado) {
		rc = -EPERM;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	{
		static const u8 cero[32];
		u8 v[32];
		unsigned int pcrs[] = { SIGNET_PCR_FASE, 7, 14 };
		int i;

		medidas_incompletas = false;
		for (i = 0; i < 3; i++)
			if (sl_leer_pcr(t, pcrs[i], v) || !memcmp(v, cero, 32))
				medidas_incompletas = true;
	}
	/* Con systemd, enter-initrd ya está medido: extenderlo otra vez dejaría
	 * el PCR 11 distinto del aprobado (y del que predice systemd). */
	rc = systemd ? 0 : sl_extender(t, SIGNET_PCR_FASE, SIGNET_FASE_ENTRAR);
	if (!rc)
		hay_pcr_fase_entrada = !sl_leer_pcr(t, SIGNET_PCR_FASE, pcr_fase_entrada);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "no se ha podido extender el PCR %d (0x%lx)", SIGNET_PCR_FASE, rc);
		rc = -EIO;
	} else if (medidas_incompletas) {
		motivo(f, "las medidas del arranque están incompletas: el firmware no ha medido el "
		       "arranque en el TPM (PCR 7, 11 o 14 a cero)");
	} else {
		fases_systemd = systemd;
		motivo(f, "fase \"%s\" (PCR %d)%s", SIGNET_FASE_ENTRAR, SIGNET_PCR_FASE,
		       systemd ? ", medida por systemd" : "");
	}
fin:
	mutex_unlock(&global);
	return rc;
}

static long op_cerrar(struct signet_fd *f)
{
	struct tpm_chip *chip;
	struct sl_tpm *t;
	long rc;

	mutex_lock(&global);
	if (cerrado) {
		rc = 0;
		goto fin;
	}
	if (fases_systemd) {
		/* leave-initrd lo extiende systemd al salir del initrd; el módulo
		 * ya no deja cargar S, y no reproduce si el PCR 11 no ha cambiado. */
		cerrado = true;
		motivo(f, "fase cerrada en el módulo; systemd extiende \"%s\" al salir del initrd",
		       SIGNET_FASE_SALIR);
		rc = 0;
		goto fin;
	}
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	rc = sl_extender(t, SIGNET_PCR_FASE, SIGNET_FASE_SALIR);
	tpm_cerrar(t, chip);
	if (rc) {
		motivo(f, "no se ha podido extender el PCR %d (0x%lx)",
		       SIGNET_PCR_FASE, rc);
		rc = -EIO;
		goto fin;
	}
	cerrado = true;
	motivo(f, "fase cerrada (PCR %d += \"%s\")%s", SIGNET_PCR_FASE, SIGNET_FASE_SALIR,
	       secreto_cargado ? "" : "; sin secreto: no se podrá reproducir hasta reiniciar");
fin:
	mutex_unlock(&global);
	return rc;
}

/* -- Salida de audio ------------------------------------------------------- */
static void fijar_intervalo(struct snd_pcm_hw_params *hw, snd_pcm_hw_param_t v,
			    unsigned int x)
{
	struct snd_interval *i = hw_param_interval(hw, v);

	i->min = x;
	i->max = x;
	i->openmin = 0;
	i->openmax = 0;
	i->integer = 1;
	i->empty = 0;
}

static int abrir_pcm(struct signet_fd *f, u32 tarjeta, u32 disp)
{
	struct snd_pcm_hw_params *hw = NULL;
	struct snd_pcm_substream *ss;
	struct snd_pcm_file *pf;
	struct snd_pcm *pcm;
	struct file *filp;
	struct inode *ino;
	char ruta[48];
	const char *driver;
	int i, rc;

	snprintf(ruta, sizeof(ruta), "/dev/snd/pcmC%uD%up", tarjeta, disp);
	filp = filp_open(ruta, O_WRONLY | O_NONBLOCK, 0);
	if (IS_ERR(filp)) {
		motivo(f, "no se puede abrir %s (%ld; ¿la usa otro programa?)",
		       ruta, PTR_ERR(filp));
		return PTR_ERR(filp);
	}
	/* Que sea de verdad un PCM de reproducción de ALSA, no un nodo falso. */
	ino = file_inode(filp);
	pcm = S_ISCHR(ino->i_mode) && imajor(ino) == CONFIG_SND_MAJOR ?
	      snd_lookup_minor_data(iminor(ino), SNDRV_DEVICE_TYPE_PCM_PLAYBACK) :
	      NULL;
	if (!pcm) {
		motivo(f, "%s no es una salida de audio de ALSA", ruta);
		rc = -ENODEV;
		goto mal;
	}
	snd_card_unref(pcm->card);
	pf = filp->private_data;
	ss = pf ? pf->substream : NULL;
	if (!ss || ss->pcm != pcm) {
		motivo(f, "%s no es una salida de audio de ALSA", ruta);
		rc = -ENODEV;
		goto mal;
	}
	driver = pcm->card->driver;
	for (i = 0; salidas_permitidas[i]; i++)
		if (!strcmp(driver, salidas_permitidas[i]))
			break;
	if (!salidas_permitidas[i]) {
		motivo(f, "salida no permitida: la tarjeta %u es «%s»", tarjeta, driver);
		rc = -EPERM;
		goto mal;
	}
	ss->f_flags &= ~O_NONBLOCK;	/* las escrituras sí esperan */

	hw = kzalloc(sizeof(*hw), GFP_KERNEL);
	if (!hw) {
		rc = -ENOMEM;
		goto mal;
	}
	_snd_pcm_hw_params_any(hw);
	snd_mask_none(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_ACCESS));
	snd_mask_set(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_ACCESS),
		     (__force unsigned int)SNDRV_PCM_ACCESS_RW_INTERLEAVED);
	snd_mask_none(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_FORMAT));
	snd_mask_set_format(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_FORMAT),
			    SNDRV_PCM_FORMAT_S16_LE);
	fijar_intervalo(hw, SNDRV_PCM_HW_PARAM_CHANNELS, f->canales);
	fijar_intervalo(hw, SNDRV_PCM_HW_PARAM_RATE, f->frecuencia);
	rc = snd_pcm_kernel_ioctl(ss, SNDRV_PCM_IOCTL_HW_PARAMS, hw);
	if (rc) {
		motivo(f, "la tarjeta «%s» no acepta %u Hz, %u canales, 16 bits (%d)",
		       driver, f->frecuencia, f->canales, rc);
		goto mal;
	}
	rc = snd_pcm_kernel_ioctl(ss, SNDRV_PCM_IOCTL_PREPARE, NULL);
	if (rc) {
		motivo(f, "la tarjeta «%s» no se puede preparar (%d)", driver, rc);
		goto mal;
	}
	kfree(hw);
	f->pcm = filp;
	f->ss = ss;
	return 0;
mal:
	kfree(hw);
	filp_close(filp, NULL);
	return rc;
}

static int a_la_tarjeta(struct signet_fd *f, const s16 *pcm, size_t tramas)
{
	int reintentos = 0;

	while (tramas) {
		snd_pcm_sframes_t r = snd_pcm_kernel_write(f->ss, pcm, tramas);

		if (r == -EPIPE && reintentos++ < 3) {	/* vacío: se rearma */
			snd_pcm_kernel_ioctl(f->ss, SNDRV_PCM_IOCTL_PREPARE, NULL);
			continue;
		}
		if (r < 0)
			return (int)r;
		pcm += r * f->canales;
		tramas -= (size_t)r;
	}
	return 0;
}

/*
 * Bluetooth: el canal L2CAP tiene que estar conectado y no ir por un
 * controlador virtual (hci_vhci): con uno, root se haría un auricular falso en
 * software y se quedaría con el SBC, como con la tarjeta Loopback.
 */
static int abrir_bt(struct signet_fd *f, int fd, u16 mtu, u8 bitpool)
{
	struct socket *sock;
	struct sock *sk;
	struct l2cap_chan *chan;
	int err, rc, conectado = 0;
	u8 bus = HCI_VIRTUAL;
	u16 omtu = 0;

	sock = sockfd_lookup(fd, &err);
	if (!sock) {
		motivo(f, "Bluetooth: ese descriptor no es un socket");
		return -EBADF;
	}
	sk = sock->sk;
	if (!sk || sk->sk_family != AF_BLUETOOTH || sk->sk_protocol != BTPROTO_L2CAP ||
	    sock->type != SOCK_SEQPACKET) {
		motivo(f, "Bluetooth: ese socket no es un canal L2CAP");
		rc = -EPROTOTYPE;
		goto mal;
	}
	lock_sock(sk);
	chan = l2cap_pi(sk)->chan;
	if (sk->sk_state == BT_CONNECTED && chan && chan->conn && chan->conn->hcon &&
	    chan->conn->hcon->hdev) {
		conectado = 1;
		bus = chan->conn->hcon->hdev->bus;
		omtu = chan->omtu;
	}
	release_sock(sk);
	if (!conectado) {
		motivo(f, "Bluetooth: el canal L2CAP no está conectado");
		rc = -ENOTCONN;
		goto mal;
	}
	if (bus == HCI_VIRTUAL) {
		motivo(f, "salida no permitida: el canal Bluetooth va por un controlador virtual");
		rc = -EPERM;
		goto mal;
	}
	if (!mtu || mtu > omtu)
		mtu = omtu;
	f->a2dp = kzalloc(sizeof(*f->a2dp), GFP_KERNEL);
	if (!f->a2dp) {
		rc = -ENOMEM;
		goto mal;
	}
	rc = sl_a2dp_iniciar(f->a2dp, f->frecuencia, f->canales, bitpool ?: 53, mtu);
	if (rc) {
		motivo(f, "Bluetooth: SBC no admite %u Hz, %u canales, bitpool %u y MTU %u",
		       f->frecuencia, f->canales, bitpool ?: 53, mtu);
		goto mal;
	}
	f->bt = sock;
	f->bt_inicio = 0;
	return 0;
mal:
	kfree_sensitive(f->a2dp);
	f->a2dp = NULL;
	sockfd_put(sock);
	return rc;
}

/* Envía un paquete A2DP, a ritmo: como mucho 150 ms por delante del audio. */
static int al_bt(void *ctx, const u8 *p, size_t n)
{
	struct signet_fd *f = ctx;
	struct msghdr msg = { .msg_flags = MSG_NOSIGNAL };
	struct kvec v = { .iov_base = (void *)p, .iov_len = n };
	u64 ahora = ktime_get_ns(), objetivo;
	int r;

	if (!f->bt_inicio)
		f->bt_inicio = ahora;
	objetivo = f->bt_inicio + div_u64((u64)f->a2dp->tiempo * NSEC_PER_SEC, f->frecuencia);
	if (objetivo > ahora + 150 * NSEC_PER_MSEC)
		msleep_interruptible((unsigned int)div_u64(objetivo - ahora - 150 * NSEC_PER_MSEC,
							   NSEC_PER_MSEC));
	r = kernel_sendmsg(f->bt, &msg, &v, 1, n);
	return r < 0 ? r : 0;
}

/* La salida: la tarjeta de sonido o Bluetooth. */
static int a_la_salida(struct signet_fd *f, s16 *pcm, size_t muestras)
{
	if (f->bt)
		return sl_a2dp_meter(f->a2dp, pcm, muestras, al_bt, f);
	return a_la_tarjeta(f, pcm, muestras);
}

/* -- Reproducir ---------------------------------------------------------------- */
static void liberar_cancion(struct signet_fd *f)
{
	if (f->pcm) {
		snd_pcm_kernel_ioctl(f->ss, SNDRV_PCM_IOCTL_DRAIN, NULL);
		filp_close(f->pcm, NULL);
		f->pcm = NULL;
		f->ss = NULL;
	}
	if (f->bt) {
		sockfd_put(f->bt);
		f->bt = NULL;
	}
	kfree_sensitive(f->a2dp);
	f->a2dp = NULL;
	if (f->aead) {
		crypto_free_aead(f->aead);	/* borra la clave expandida */
		f->aead = NULL;
	}
	kfree_sensitive(f->buf);
	f->buf = NULL;
	kvfree_sensitive(f->trabajo, (size_t)f->canales * f->mpt * sizeof(s32));
	kvfree_sensitive(f->muestras, (size_t)f->canales * f->mpt * sizeof(s16));
	f->trabajo = NULL;
	f->muestras = NULL;
	if (f->mem_marca)
		kvfree_sensitive(f->mem_marca, sl_marca_memoria(f->canales));
	kvfree_sensitive(f->cola, (size_t)SL_MARCA_RETARDO * f->canales * sizeof(s16));
	f->mem_marca = NULL;
	f->cola = NULL;
	f->abierto = false;
}

static int leer_reglas(struct signet_fd *f, const u8 *r, u32 *nivel_minimo)
{
	if (memcmp(r, SIGNET_REGLAS_MAGIA, 4) || r[4] != 1)
		return -EINVAL;
	*nivel_minimo = r[5];
	f->flac = r[6] & SIGNET_REGLAS_FLAC;
	f->canales = r[7];
	f->frecuencia = get_unaligned_be32(r + 8);
	f->mpt = get_unaligned_be32(r + 12);
	f->ntramas = get_unaligned_be32(r + 16);
	if (*nivel_minimo > SIGNET_NIVEL_N1 || f->canales < 1 || f->canales > 8 ||
	    f->frecuencia < 8000 || f->frecuencia > 192000 ||
	    f->mpt < 1 || f->mpt > 48000 || f->ntramas < 1 ||
	    (r[6] & ~SIGNET_REGLAS_INDICADORES) || (f->flac && f->mpt > SL_FLAC_MAX_BLOQUE))
		return -EINVAL;
	return 0;
}

static long op_abrir(struct signet_fd *f, void __user *arg)
{
	char cod[24];
	static const char *const nombres[] = { "N3", "N2", "N1" };
	struct signet_abrir a;
	struct sl_blob *d = NULL;
	struct tpm_chip *chip;
	struct sl_tpm *t;
	u8 *lic = NULL, reglas[SIGNET_TAM_REGLAS], et[SL_TAM_ETIQUETA];
	u8 s[SL_TAM_SECRETO], clave[64], w[32], *wcifrada = NULL;
	size_t nw = 0;
	size_t nclave = 0;
	u32 nivel_min, nivel;
	long rc;

	if (f->abierto)
		return -EBUSY;
	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;

	mutex_lock(&global);
	if (!secreto_cargado || !cerrado) {
		mutex_unlock(&global);
		motivo(f, "el módulo no está listo: hay que cargar el secreto y cerrar la fase al arrancar");
		return -EPERM;
	}
	memcpy(s, secreto, sizeof(s));
	mutex_unlock(&global);

	d = kcalloc(2, sizeof(*d), GFP_KERNEL);
	lic = kmalloc(MAX_LICENCIA, GFP_KERNEL);
	wcifrada = kmalloc(MAX_LICENCIA, GFP_KERNEL);
	if (!d || !lic) {
		rc = -ENOMEM;
		goto fin;
	}
	rc = blob_de_usuario(&a.d_pub, &d[0]) ?: blob_de_usuario(&a.d_priv, &d[1]);
	if (!rc && (a.licencia.len < 1 || a.licencia.len > MAX_LICENCIA ||
		    a.reglas.len != SIGNET_TAM_REGLAS))
		rc = -EINVAL;
	if (!rc && (copy_from_user(lic, u64_to_user_ptr(a.licencia.ptr), a.licencia.len) ||
		    copy_from_user(reglas, u64_to_user_ptr(a.reglas.ptr), sizeof(reglas))))
		rc = -EFAULT;
	if (rc) {
		motivo(f, "petición mal formada");
		goto fin;
	}
	if (leer_reglas(f, reglas, &nivel_min)) {
		motivo(f, "reglas no válidas");
		rc = -EINVAL;
		goto fin;
	}
	nivel = nivel_efectivo();
	if (nivel_min > nivel) {
		motivo(f, "este lanzamiento exige nivel %s y este sistema es %s%s",
		       nombres[nivel_min], nombres[nivel],
		       nivel == SIGNET_NIVEL_N3 ? " (falta lockdown=confidentiality)" : "");
		rc = -EACCES;
		goto fin;
	}
	if (sl_id_dispositivo(&d[0], f->id)) {
		motivo(f, "la clave del dispositivo no es válida");
		rc = -EINVAL;
		goto fin;
	}
	/* Las compras nuevas exigen la lista de revocaciones con la que se
	 * vendieron (viene en el archivo): así todos acaban teniéndola. */
	mutex_lock(&global);
	if (sl_reglas_lista(reglas, sizeof(reglas)) > (hay_lista ? lista.version : 0)) {
		mutex_unlock(&global);
		motivo(f, "esta compra exige la lista de revocaciones n.º %u: hay que cargarla "
		       "(viene en el archivo)", sl_reglas_lista(reglas, sizeof(reglas)));
		rc = -EKEYEXPIRED;
		goto fin;
	}
	mutex_unlock(&global);

	/* La clave de la canción se desenvuelve aquí y no sale del kernel. */
	sl_etiqueta_reglas(reglas, sizeof(reglas), et);
	t = tpm_abrir(&chip);
	if (IS_ERR(t)) {
		rc = PTR_ERR(t);
		motivo(f, "no hay TPM");
		goto fin;
	}
	/* Si el PCR 11 sigue como en enter-initrd, la fase no se cerró (por
	 * ejemplo, systemd no extendió leave-initrd): cualquiera podría
	 * desprecintar S con el TPM. No se reproduce. */
	if (hay_pcr_fase_entrada) {
		u8 v[32];

		rc = sl_leer_pcr(t, SIGNET_PCR_FASE, v);
		if (rc || !memcmp(v, pcr_fase_entrada, 32)) {
			tpm_cerrar(t, chip);
			motivo(f, rc ? "no se ha podido leer el PCR %d (%s)" :
			       "la fase de arranque sigue abierta (PCR %d sin \"leave-initrd\"): "
			       "no se reproduce", SIGNET_PCR_FASE, explicar_tpm(rc));
			rc = -EPERM;
			goto fin;
		}
	}
	/* La licencia original o una copia (emparejamiento); no se abre si ya se
	 * liberó en este dispositivo. */
	rc = sl_abrir_licencia(t, s, &d[0], &d[1], lic, a.licencia.len, reglas,
			       sizeof(reglas), clave, sizeof(clave), &nclave);
	if (rc) {
		tpm_cerrar(t, chip);
		motivo(f, "%s%s", explicar_tpm(rc), codigo_tpm(rc, cod));
		rc = -EACCES;
		goto fin;
	}
	/* La clave de marca: sin ella no se reproduce (si no, la marca saldría de
	 * algo público y cualquiera podría estampar la de este dispositivo). */
	rc = !wcifrada || a.marca.len < 1 || a.marca.len > MAX_LICENCIA ? -EINVAL :
	     copy_from_user(wcifrada, u64_to_user_ptr(a.marca.ptr), a.marca.len) ? -EFAULT :
	     sl_desenvolver(t, s, &d[0], &d[1], wcifrada, a.marca.len,
			    (const u8 *)"signet-marca", 13, w, sizeof(w), &nw);
	tpm_cerrar(t, chip);
	if (rc || nw != sizeof(w)) {
		motivo(f, "falta la clave de marca de este dispositivo, o no es suya "
		       "(hay que darlo de alta en la tienda)");
		rc = -EACCES;
		goto fin;
	}
	if (nclave != 32) {
		motivo(f, "la licencia no contiene una clave AES-256");
		rc = -EBADMSG;
		goto fin;
	}

	f->aead = crypto_alloc_aead("gcm(aes)", 0, 0);
	if (IS_ERR(f->aead)) {
		rc = PTR_ERR(f->aead);
		f->aead = NULL;
		motivo(f, "no hay AES-GCM en el kernel");
		goto fin;
	}
	rc = crypto_aead_setkey(f->aead, clave, 32) ?:
	     crypto_aead_setauthsize(f->aead, TAM_ETIQ_GCM);
	if (rc) {
		motivo(f, "no se ha podido preparar AES-GCM");
		goto fin;
	}
	if (f->flac) {
		f->tambuf = 4 + SL_FLAC_MAX_TRAMA(f->canales, f->mpt) + TAM_ETIQ_GCM;
		f->trabajo = kvmalloc_array((size_t)f->canales * f->mpt, sizeof(s32), GFP_KERNEL);
		f->muestras = kvmalloc_array((size_t)f->canales * f->mpt, sizeof(s16), GFP_KERNEL);
	} else {
		f->tambuf = 4 + (size_t)f->mpt * f->canales * 2 + TAM_ETIQ_GCM;
	}
	f->buf = kmalloc(f->tambuf, GFP_KERNEL);
	if (!f->buf || (f->flac && (!f->trabajo || !f->muestras))) {
		rc = -ENOMEM;
		goto fin;
	}
	if (a.bt_fd >= 0 && !(reglas[6] & SIGNET_REGLAS_BLUETOOTH)) {
		motivo(f, "este lanzamiento no permite Bluetooth (reglas)");
		rc = -EPERM;
		goto fin;
	}
	rc = a.bt_fd >= 0 ? abrir_bt(f, a.bt_fd, a.bt_mtu, a.bt_bitpool) :
	     abrir_pcm(f, a.tarjeta, a.dispositivo);
	if (rc)
		goto fin;
	f->mem_marca = kvmalloc(sl_marca_memoria(f->canales), GFP_KERNEL);
	f->cola = kvmalloc_array((size_t)SL_MARCA_RETARDO * f->canales, sizeof(s16), GFP_KERNEL);
	if (!f->mem_marca || !f->cola) {
		rc = -ENOMEM;
		goto fin;
	}
	sl_marca_iniciar(&f->marca, w, f->canales, f->mem_marca);
	f->siguiente = 0;
	f->abierto = true;
	motivo(f, "sonando%s (nivel %s, dispositivo %s)", f->bt ? " por Bluetooth" : "",
	       nombres[nivel], f->id);
	rc = 0;
fin:
	if (rc)
		liberar_cancion(f);
	memzero_explicit(s, sizeof(s));
	memzero_explicit(clave, sizeof(clave));
	kfree(d);
	kfree(lic);
	kfree_sensitive(wcifrada);
	memzero_explicit(w, sizeof(w));
	return rc;
}

static ssize_t signet_write(struct file *file, const char __user *ubuf,
			   size_t n, loff_t *pos)
{
	struct signet_fd *f = file->private_data;
	DECLARE_CRYPTO_WAIT(espera);
	struct aead_request *req;
	struct scatterlist sg;
	size_t lleno, ct, nad, ini, nmuestras;
	s16 *pcm;
	ssize_t rc;
	u8 h = 0;

	mutex_lock(&f->m);
	if (!f->abierto) {
		rc = -EBADFD;
		goto fin;
	}
	if (f->siguiente >= f->ntramas) {
		rc = -ENOSPC;
		goto fin;
	}
	lleno = (size_t)f->mpt * f->canales * 2;
	if (f->flac) {
		/*
		 * nonce || h || cabecera FLAC (h bytes, en claro) || resto cifrado
		 * || etiqueta. AAD: índice || cabecera FLAC.
		 */
		if (n < TAM_NONCE_GCM + 1 + 10 + TAM_ETIQ_GCM ||
		    n > TAM_NONCE_GCM + 1 + SL_FLAC_MAX_TRAMA(f->canales, f->mpt) + TAM_ETIQ_GCM ||
		    get_user(h, (const u8 __user *)ubuf + TAM_NONCE_GCM)) {
			rc = -EINVAL;
			goto fin;
		}
		if (h < 6 || h > 16 || TAM_NONCE_GCM + 1 + h + TAM_ETIQ_GCM > n) {
			rc = -EINVAL;
			goto fin;
		}
		nad = 4 + h;
		ct = n - TAM_NONCE_GCM - 1 - h - TAM_ETIQ_GCM;
		ini = TAM_NONCE_GCM + 1;
	} else {
		if (n < TAM_NONCE_GCM + TAM_ETIQ_GCM + 2 ||
		    n > TAM_NONCE_GCM + lleno + TAM_ETIQ_GCM) {
			rc = -EINVAL;
			goto fin;
		}
		ct = n - TAM_NONCE_GCM - TAM_ETIQ_GCM;
		if (ct % (2 * f->canales) || (ct != lleno && f->siguiente != f->ntramas - 1)) {
			rc = -EINVAL;
			goto fin;
		}
		nad = 4;
		ini = TAM_NONCE_GCM;
	}
	if (copy_from_user(f->iv, ubuf, TAM_NONCE_GCM) ||
	    copy_from_user(f->buf + 4, ubuf + ini, n - ini)) {
		rc = -EFAULT;
		goto fin;
	}
	put_unaligned_be32(f->siguiente, f->buf);	/* aad: índice de la trama */

	req = aead_request_alloc(f->aead, GFP_KERNEL);
	if (!req) {
		rc = -ENOMEM;
		goto fin;
	}
	sg_init_one(&sg, f->buf, nad + ct + TAM_ETIQ_GCM);
	aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP |
				  CRYPTO_TFM_REQ_MAY_BACKLOG, crypto_req_done, &espera);
	aead_request_set_ad(req, nad);
	aead_request_set_crypt(req, &sg, &sg, ct + TAM_ETIQ_GCM, f->iv);
	rc = crypto_wait_req(crypto_aead_decrypt(req), &espera);
	aead_request_free(req);
	if (rc) {
		motivo(f, "la trama %u no supera la verificación (modificada o fuera de orden)",
		       f->siguiente);
		rc = -EBADMSG;
		goto borrar;
	}
	if (f->flac) {
		/* La trama FLAC entera (cabecera y lo descifrado) está seguida en buf + 4. */
		int r = sl_flac_trama(f->buf + 4, h + ct, f->frecuencia, f->canales,
				      f->trabajo, f->muestras, f->mpt);

		if (r < 0 || ((u32)r != f->mpt && f->siguiente != f->ntramas - 1)) {
			motivo(f, "la trama %u no es FLAC válido para estas reglas", f->siguiente);
			rc = -EBADMSG;
			goto borrar;
		}
		pcm = f->muestras;
		nmuestras = (size_t)r;
	} else {
		pcm = (s16 *)(f->buf + 4);
		nmuestras = ct / (2 * f->canales);
	}
	sl_marca_aplicar(&f->marca, pcm, nmuestras);
	rc = a_la_salida(f, pcm, nmuestras);
	if (!rc && f->siguiente == f->ntramas - 1) {
		/* la marca va SL_MARCA_RETARDO muestras por detrás: el final */
		sl_marca_terminar(&f->marca, f->cola);
		rc = a_la_salida(f, f->cola, SL_MARCA_RETARDO);
		memzero_explicit(f->cola, (size_t)SL_MARCA_RETARDO * f->canales * sizeof(s16));
		if (!rc && f->bt)
			rc = sl_a2dp_terminar(f->a2dp, al_bt, f);
	}
	if (rc) {
		motivo(f, "error al escribir en la %s (%zd)", f->bt ? "salida Bluetooth" : "tarjeta",
		       rc);
		goto borrar;
	}
	f->siguiente++;
	if (f->siguiente == f->ntramas)
		motivo(f, "canción terminada");
	rc = (ssize_t)n;
borrar:
	memzero_explicit(f->buf, f->tambuf);
	if (f->flac) {
		memzero_explicit(f->trabajo, (size_t)f->canales * f->mpt * sizeof(s32));
		memzero_explicit(f->muestras, lleno);
	}
fin:
	mutex_unlock(&f->m);
	return rc;
}

/* -- Dispositivo ----------------------------------------------------------- */
static long op_estado(struct signet_fd *f, void __user *arg)
{
	struct signet_estado e = { 0 };

	e.nivel = nivel_efectivo();
	mutex_lock(&global);
	e.secreto_cargado = secreto_cargado;
	e.cerrado = cerrado;
	mutex_unlock(&global);
	e.sonando = f->abierto;
	e.version = version_actual;
	e.medidas_incompletas = medidas_incompletas;
	strscpy(e.id, f->id, sizeof(e.id));
	strscpy(e.motivo, f->motivo, sizeof(e.motivo));
	return copy_to_user(arg, &e, sizeof(e)) ? -EFAULT : 0;
}

static long signet_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct signet_fd *f = file->private_data;
	void __user *p = (void __user *)arg;
	long rc;

	if (cmd != SIGNET_IOC_ESTADO && cmd != SIGNET_IOC_ABRIR &&
	    !capable(CAP_SYS_ADMIN))
		return -EPERM;
	mutex_lock(&f->m);
	switch (cmd) {
	case SIGNET_IOC_ESTADO:
		rc = op_estado(f, p);
		break;
	case SIGNET_IOC_APROVISIONAR:
		rc = op_aprovisionar(f, p);
		break;
	case SIGNET_IOC_CARGAR:
		rc = op_cargar(f, p);
		break;
	case SIGNET_IOC_ENTRAR:
		rc = op_entrar(f, false);
		break;
	case SIGNET_IOC_ENTRAR_SYSTEMD:
		rc = op_entrar(f, true);
		break;
	case SIGNET_IOC_RESELLAR:
		rc = op_resellar(f, p);
		break;
	case SIGNET_IOC_APROBAR_UKI:
		rc = op_aprobar_uki(f, p);
		break;
	case SIGNET_IOC_INTERMEDIOS:
		rc = op_intermedios(f, p);
		break;
	case SIGNET_IOC_COMPROBAR:
		rc = op_comprobar(f, p);
		break;
	case SIGNET_IOC_REVOCACIONES:
		rc = op_revocaciones(f, p);
		break;
	case SIGNET_IOC_IDENTIDAD:
		rc = op_identidad(f, p);
		break;
	case SIGNET_IOC_RETO:
		rc = op_reto(f, p);
		break;
	case SIGNET_IOC_ATESTAR:
		rc = op_atestar(f, p);
		break;
	case SIGNET_IOC_COPIAR:
		rc = op_copiar(f, p, false);
		break;
	case SIGNET_IOC_TRANSFERIR:
		rc = op_copiar(f, p, true);
		break;
	case SIGNET_IOC_RECOGER:
		rc = op_desemparejar(f, p, true);
		break;
	case SIGNET_IOC_PONER_PIN:
		rc = op_pin(f, p, true);
		break;
	case SIGNET_IOC_DESBLOQUEAR:
		rc = op_pin(f, p, false);
		break;
	case SIGNET_IOC_LIBERAR:
		rc = op_liberar(f, p);
		break;
	case SIGNET_IOC_DESEMPAREJAR:
		rc = op_desemparejar(f, p, false);
		break;
	case SIGNET_IOC_CONVERTIR:
		rc = op_convertir(f, p);
		break;
	case SIGNET_IOC_REVOCAR:
		rc = op_revocar(f, p);
		break;
	case SIGNET_IOC_CERRAR:
		rc = op_cerrar(f);
		break;
	case SIGNET_IOC_ABRIR:
		rc = op_abrir(f, p);
		break;
	default:
		rc = -ENOTTY;
	}
	mutex_unlock(&f->m);
	return rc;
}

static int signet_open(struct inode *ino, struct file *file)
{
	struct signet_fd *f = kzalloc(sizeof(*f), GFP_KERNEL);

	if (!f)
		return -ENOMEM;
	mutex_init(&f->m);
	file->private_data = f;
	return 0;
}

static int signet_release(struct inode *ino, struct file *file)
{
	struct signet_fd *f = file->private_data;

	liberar_cancion(f);
	kfree_sensitive(f);
	return 0;
}

static const struct file_operations signet_fops = {
	.owner = THIS_MODULE,
	.open = signet_open,
	.release = signet_release,
	.write = signet_write,
	.unlocked_ioctl = signet_ioctl,
	.llseek = noop_llseek,
};

static struct miscdevice signet_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "signet",
	.fops = &signet_fops,
	.mode = 0666,
};

static int __init signet_init(void)
{
	int rc = misc_register(&signet_misc);

	if (!rc)
		pr_info("signet: reproductor N2 listo (nivel efectivo %s)\n",
			nivel_efectivo() == SIGNET_NIVEL_N2 ? "N2" : "N3");
	return rc;
}

static void __exit signet_exit(void)
{
	misc_deregister(&signet_misc);
	kfree(intermedios);
	kvfree(lista_buf);
	memzero_explicit(secreto, sizeof(secreto));
	base = 0;
}

module_init(signet_init);
module_exit(signet_exit);
MODULE_LICENSE("GPL");
/* La cadena del certificado de la EK suele ir firmada con ECDSA (módulo aparte
 * en los kernels de distribución). Con modprobe se carga antes; un initramfs
 * que use insmod tiene que incluirla él (véase n2/vm/construir.sh). */
MODULE_SOFTDEP("pre: ecdsa_generic");
/* efivar_get_variable: dbx actual para volver a sellar (SIGNET_IOC_RESELLAR). */
MODULE_IMPORT_NS("EFIVAR");
MODULE_DESCRIPTION("Reproductor .signet de nivel N2 (prototipo)");
