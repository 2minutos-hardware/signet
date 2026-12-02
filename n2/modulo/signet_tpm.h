/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Núcleo TPM de .signet N2: órdenes TPM 2.0 con sesiones cifradas propias.
 *
 * Todas las órdenes que mueven un secreto usan una sesión con sal (ECDH contra
 * la EK del TPM) y cifrado de parámetros AES-128-CFB, para que no se pueda
 * espiar en el bus del TPM:
 *   - Create de D y del objeto sellado: el secreto S viaja cifrado (decrypt).
 *   - Unseal de S: la respuesta viaja cifrada (encrypt).
 *   - RSA_Decrypt de la licencia: la clave de la canción viaja cifrada
 *     (encrypt) y la autorización es un HMAC con S, que nunca viaja en claro.
 *
 * La sal va cifrada para la EK (Endorsement Key, ECC P-256 con la plantilla
 * estándar del TCG), y solo si su certificado (NV 0x01C0000A, con los
 * intermedios de 0x01C00100 en adelante) lleva a una raíz de un fabricante de
 * TPM compilada en el módulo y la clave coincide. Así, alguien interpuesto en
 * el bus no puede hacerse pasar por el TPM con una clave suya: la privada de
 * la EK no sale nunca de un TPM auténtico, y la EK es restringida (no hace
 * ECDH a petición), así que no puede usar otro TPM auténtico para descifrar
 * la sal.
 *
 * Objetos:
 *   EK la del TPM (se regenera cada vez, es determinista).
 *   P  primaria ECC P-256 bajo owner (se regenera cada vez, es determinista).
 *   D  clave del dispositivo, RSA-2048 de descifrado, authValue = S.
 *   K  clave de firma del dispositivo, RSA-2048, authValue = S. Convierte
 *      las aprobaciones genéricas de la autoridad en aprobaciones locales.
 *   C  contador de revocación en NV (monótono: aunque se borre, el TPM lo
 *      recrea con un valor >= que cualquier contador anterior). Solo lo
 *      incrementa quien tiene S. Su valor al aprovisionar es la «base».
 *   O  objeto sellado con S y la base. No fija valores de PCR del arranque,
 *      sino que acepta cualquier aprobación local firmada por K:
 *        PolicyPCR(PCR de fase) y PolicyNV(C <= umbral)  == lo firmado por K
 *        PolicyAuthorize(K)
 *        PolicyPCR(PCR fijos: 7 Secure Boot, 14 MOK) con su valor de entonces
 *
 * Actualizar: la autoridad firma «la UKI con este PCR 11 está aprobada,
 * versión r» (genérica, igual para todos). El módulo, que tiene S, la comprueba
 * y la convierte en local con umbral = base + r. Revocar: la autoridad firma
 * «revocado todo lo anterior a la versión F» y el módulo sube C hasta
 * base + F; las aprobaciones locales con umbral menor dejan de valer.
 */
#ifndef SIGNET_TPM_H
#define SIGNET_TPM_H

#include "signet_plat.h"

#define SL_TAM_ORDEN	4096
#define SL_TAM_SECRETO	32
#define SL_MAX_BLOB	1024
#define SL_TAM_CERTS	8192	/* certificado de la EK y su cadena */
#define SL_MAX_CADENA	6

/* Certificados de la EK en NV (perfil de credenciales de EK del TCG). */
#define SL_NV_EK_CERT	0x01C0000A	/* EK ECC P-256, plantilla L-2 */
#define SL_NV_CADENA	0x01C00100	/* intermedios, uno por índice */

/* Errores de la comprobación del TPM (errno negativos). */
#define SL_E_SIN_CERT	(-ENOKEY)	/* no hay certificado de la EK */
#define SL_E_CADENA	(-EKEYREJECTED)	/* no lleva a una raíz de confianza */
#define SL_E_EK_DISTINTA (-EBADE)	/* la EK no es la del certificado */
/* Texto de esos errores, o NULL si `rc` no es uno de ellos. */
const char *sl_explicar(int rc);

struct sl_tpm {
	void *transporte;
	u32 primaria;
	u8 nombre_primaria[34];
	u32 ek;
	u8 ek_xy[64];		/* la de su certificado, ya comprobada */
	int ek_ok;		/* ek_xy es válida (se puede traer de antes) */
	/*
	 * Intermedios de la cadena de la EK que no están en el TPM (los da quien
	 * llama, de disco: por ejemplo, el de AMD y el de Microsoft para Pluton).
	 * No hace falta fiarse de ellos: se comprueban con la cadena.
	 */
	const struct sl_der *intermedios;
	int nintermedios;
	u8 certs[SL_TAM_CERTS];
	u8 cmd[SL_TAM_ORDEN];
	u8 rsp[SL_TAM_ORDEN];
	u8 aux[SL_TAM_ORDEN];
	u32 ultimo_rc;		/* último código de respuesta del TPM */
};

/* Un blob TPM2B tal como lo da el TPM (2 bytes de tamaño + datos). */
struct sl_blob {
	u8 datos[SL_MAX_BLOB];
	u16 n;
};

/* Selección de PCR del banco SHA-256 (mapa de bits de 24 PCR). */
struct sl_pcrs {
	u8 mapa[3];
};

static inline void sl_pcrs_poner(struct sl_pcrs *p, unsigned int i)
{
	p->mapa[i / 8] |= 1u << (i % 8);
}

/* Autoridad que firma los estados de arranque válidos: RSA-2048, e = 65537. */
struct sl_autoridad {
	u8 modulo[256];
};

/* Índice NV del contador de revocación (rango owner). */
#define SL_NV_INDICE	0x0181A110

/* Aprobación genérica de la autoridad: SHA-256("signet-aprobacion" || pcr ||
 * versión) firmado con RSASSA-SHA256. */
struct sl_aprobacion {
	u8 pcr[32];		/* valor del PCR de fase en "enter-initrd" */
	u32 version;
	u8 firma[256];
};

/* Aprobación local: la política sl_politica_local(pcr, umbral) firmada por K. */
struct sl_aprobacion_local {
	u8 pcr[32];
	u64 umbral;
	u8 firma[256];
};

/* Revocación: SHA-256("signet-revocacion" || hasta) firmado por la autoridad. */
struct sl_revocacion {
	u32 hasta;
	u8 firma[256];
};

/*
 * Errores: <0 es errno (transporte, formato); >0 es un código TPM_RC (véase
 * t->ultimo_rc).
 */
/*
 * Crea la primaria y la EK. La primera vez (t->ek_ok == 0) comprueba la EK con
 * su certificado y la deja en t->ek_xy; después, solo que el TPM da la misma.
 */
int sl_primaria(struct sl_tpm *t);
/* Vacía la primaria y la EK. */
void sl_soltar(struct sl_tpm *t);
void sl_vaciar(struct sl_tpm *t, u32 handle);

/* Crea C, D, K y O. Devuelve S y la base del contador; los blobs (cifrados
 * por el TPM) los guarda el usuario. */
int sl_aprovisionar(struct sl_tpm *t, const struct sl_pcrs *fijos,
		    u8 secreto[SL_TAM_SECRETO], u64 *base,
		    struct sl_blob *d_pub, struct sl_blob *d_priv,
		    struct sl_blob *k_pub, struct sl_blob *k_priv,
		    struct sl_blob *o_pub, struct sl_blob *o_priv);

/*
 * Desprecinta S y la base. Solo funciona si el PCR de fase actual es el de
 * la aprobación local, si el contador no supera su umbral (no está revocada)
 * y si los PCR fijos no han cambiado.
 */
int sl_desprecintar(struct sl_tpm *t, const struct sl_pcrs *fase,
		    const struct sl_pcrs *fijos,
		    const struct sl_aprobacion_local *al,
		    const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		    const struct sl_blob *o_pub, const struct sl_blob *o_priv,
		    u8 secreto[SL_TAM_SECRETO], u64 *base);

/*
 * Crea otro O con S y la base para la política dada (la de un PCR 7 previsto,
 * véase signet_registro.h). Necesita S.
 */
int sl_sellar_o(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO], u64 base,
		const u8 politica[32], struct sl_blob *o_pub, struct sl_blob *o_priv);
/* La authPolicy de un objeto (su TPM2B_PUBLIC). */
int sl_politica_de_publica(const struct sl_blob *pub, u8 politica[32]);
/* Nombre de un objeto: nameAlg (SHA-256) || H(área pública). */
int sl_nombre_de_publica(const struct sl_blob *pub, u8 nombre[34]);

/* Comprueba una aprobación genérica de la autoridad y la convierte en local
 * (umbral = base + versión, firmada por K). Necesita S. */
int sl_convertir(struct sl_tpm *t, const struct sl_autoridad *a,
		 const struct sl_pcrs *fase, const u8 secreto[SL_TAM_SECRETO],
		 u64 base, const struct sl_aprobacion *ap,
		 const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		 struct sl_aprobacion_local *al);

/* Firma con K la aprobación local (pcr, base + versión), sin pasar por la
 * autoridad: para las UKI que el módulo aprueba él mismo. Necesita S. */
int sl_aprobar_local(struct sl_tpm *t, const struct sl_pcrs *fase,
		     const u8 secreto[SL_TAM_SECRETO], u64 base, const u8 pcr[32],
		     u32 version, const struct sl_blob *k_pub,
		     const struct sl_blob *k_priv, struct sl_aprobacion_local *al);

/* Comprueba una revocación de la autoridad y sube el contador hasta
 * base + hasta (nunca lo baja). Necesita S. Devuelve el valor final. */
int sl_revocar(struct sl_tpm *t, const struct sl_autoridad *a,
	       const u8 secreto[SL_TAM_SECRETO], u64 base,
	       const struct sl_revocacion *rv, u64 *contador);

int sl_contador(struct sl_tpm *t, u64 *valor);
int sl_leer_pcr(struct sl_tpm *t, unsigned int pcr, u8 valor[32]);

#define SL_TAM_APROBACION	296
#define SL_TAM_LOCAL		300
#define SL_TAM_REVOCACION	264
int sl_leer_aprobacion(const u8 *b, size_t n, struct sl_aprobacion *ap);
int sl_leer_local(const u8 *b, size_t n, struct sl_aprobacion_local *al);
void sl_escribir_local(const struct sl_aprobacion_local *al, u8 b[SL_TAM_LOCAL]);
int sl_leer_revocacion(const u8 *b, size_t n, struct sl_revocacion *rv);
void sl_politica_local(const struct sl_pcrs *fase, const u8 pcr[32], u64 umbral,
		       u8 digest[32]);
void sl_mensaje_aprobacion(const struct sl_aprobacion *ap, u8 resumen[32]);
void sl_mensaje_revocacion(const struct sl_revocacion *rv, u8 resumen[32]);

/* Pone a cero un PCR que se pueda reiniciar (16 o 23). Solo para pruebas. */
int sl_reiniciar_pcr(struct sl_tpm *t, unsigned int pcr);

/* Parte una serie de certificados DER seguidos. Devuelve cuántos (hasta max). */
int sl_partir_der(const u8 *b, size_t n, struct sl_der *der, int max);

/* Extiende `pcr` con SHA-256(suceso), como hace systemd con sus fases. */
int sl_extender(struct sl_tpm *t, unsigned int pcr, const char *suceso);

/*
 * Desenvuelve la licencia con D (autorizado con S). `etiqueta` es la etiqueta
 * OAEP, terminada en byte cero. La clave de la canción sale en `clave`.
 */
int sl_desenvolver(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		   const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		   const u8 *licencia, size_t nlicencia,
		   const u8 *etiqueta, size_t netiqueta,
		   u8 *clave, size_t cap, size_t *nclave);

/*
 * ID del dispositivo: SHA-256 del SubjectPublicKeyInfo DER de D, primeros 8
 * bytes en hexadecimal (16 caracteres + '\0'). Igual que en Python.
 */
int sl_id_dispositivo(const struct sl_blob *d_pub, char id[17]);

/* Etiqueta OAEP de las reglas: hex(SHA-256(reglas)[:16]) + '\0' (33 bytes). */
#define SL_TAM_ETIQUETA 33
void sl_etiqueta_reglas(const u8 *reglas, size_t n, u8 etiqueta[SL_TAM_ETIQUETA]);

#endif
