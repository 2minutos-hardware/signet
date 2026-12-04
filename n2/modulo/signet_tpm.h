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
/* Atestación rechazada (emparejamiento), por motivos. */
#define SL_E_ATEST_RETO		(-0x5301)	/* no resolvió este reto */
#define SL_E_ATEST_CLAVES	(-0x5302)	/* K o D no son como las del módulo */
#define SL_E_ATEST_OBJETO	(-0x5303)	/* lo certificado no es la clave dada */
#define SL_E_ATEST_CREACION	(-0x5304)	/* creadas fuera de un arranque aprobado */
#define SL_E_ATEST_FIRMA	(-0x5305)	/* la firma no es de K */
#define SL_E_ATEST_DATOS	(-0x5306)	/* hecha para otro reto, nivel o destinatario */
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
	u8 tmp[2048];		/* para montar órdenes largas (emparejamiento) */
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

/*
 * Crea C, D, K y O. Devuelve S y la base del contador; los blobs (cifrados
 * por el TPM) los guarda el usuario. Si `crea` no es NULL, D y K se crean
 * apuntando el PCR de fase (`fase`), y `crea` recibe sus datos de creación y
 * tickets (D: [0] y [1]; K: [2] y [3]), con los que luego se prueba que son
 * claves de Signet (sl_atestar).
 */
int sl_aprovisionar(struct sl_tpm *t, const struct sl_pcrs *fase,
		    const struct sl_pcrs *fijos,
		    u8 secreto[SL_TAM_SECRETO], u64 *base,
		    struct sl_blob *d_pub, struct sl_blob *d_priv,
		    struct sl_blob *k_pub, struct sl_blob *k_priv,
		    struct sl_blob *o_pub, struct sl_blob *o_priv,
		    struct sl_blob crea[4]);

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

/*
 * Emparejamiento (SPEC 13.2 y 13.3). La llave le pone un reto al dispositivo
 * B para su EK (comprobada con su certificado) y su clave de firma K_B; B lo
 * resuelve con ActivateCredential (prueba que K_B está en ese TPM) y firma con
 * K_B un Certify de su D_B; la llave lo comprueba y le envuelve la clave de la
 * canción para D_B sin sacarla de su entorno seguro.
 */
#define SL_TAM_CRED		(2 + 2 + 32 + 2 + 32)	/* TPM2B_ID_OBJECT */
#define SL_TAM_SECRETO_CRED	(2 + 2 + 32 + 2 + 32)	/* TPM2B_ENCRYPTED_SECRET (ECC) */
#define SL_TAM_RETO		(32 + SL_TAM_CRED + SL_TAM_SECRETO_CRED)
#define SL_MAX_ATTEST		256
struct sl_reto {
	u8 nonce[32];
	u8 cred[SL_TAM_CRED];
	u8 secreto[SL_TAM_SECRETO_CRED];
};
struct sl_atestacion {
	u8 credencial[32];		/* lo que sacó ActivateCredential */
	/* TPMS_ATTEST de CertifyCreation de D_B y de K_B, firmados por K_B */
	u8 attest[2][SL_MAX_ATTEST];
	u16 nattest[2];
	u8 firma[2][256];
};
/* Reto para la EK de B (x||y ya comprobada) y su K_B. Sin TPM. */
int sl_reto(const u8 ek_xy[64], const struct sl_blob *k_pub, struct sl_reto *r);
/*
 * B: resuelve el reto (ActivateCredential: K_B está en el TPM de su EK) y
 * certifica con K_B cómo se crearon D_B y K_B (CertifyCreation), con `datos`.
 * `crea`: los datos de creación y tickets de sl_aprovisionar.
 */
int sl_atestar(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
	       const struct sl_blob *k_pub, const struct sl_blob *k_priv,
	       const struct sl_blob *d_pub, const struct sl_blob *d_priv,
	       const struct sl_blob crea[4], const struct sl_reto *r,
	       const u8 datos[32], struct sl_atestacion *a);
/*
 * La llave: comprueba la atestación de B, también que D_B y K_B se crearon
 * con el PCR de fase en uno de los estados `validos` (enter-initrd de una UKI
 * aprobada: solo el initramfs aprobado, es decir, el módulo, pudo crearlas).
 * `crea_d` y `crea_k`: los datos de creación que manda B. 0 o -EKEYREJECTED.
 */
int sl_comprobar_atestacion(struct sl_tpm *t, const struct sl_reto *r,
			    const struct sl_blob *k_pub, const struct sl_blob *d_pub,
			    const struct sl_blob *crea_d, const struct sl_blob *crea_k,
			    const struct sl_pcrs *fase, const u8 (*validos)[32],
			    int nvalidos, const u8 datos[32],
			    const struct sl_atestacion *a);
/* Envuelve `clave` para la D de destino (RSA-OAEP con etiqueta) en el TPM. */
int sl_reenvolver(struct sl_tpm *t, const u8 *clave, size_t nclave,
		  const struct sl_blob *d_destino, const u8 *etiqueta, size_t netiqueta,
		  u8 salida[256]);
/*
 * Lo que va en el CertifyCreation: H(nonce || nivel || ID de D || ID del otro).
 * El otro es el dispositivo para el que atestigua quien recibe (que ya lo ha
 * comprobado: atestación en los dos sentidos); quien envía atestigua sin otro
 * (`d_pub_otro` = NULL: 16 ceros).
 */
void sl_datos_atestacion(const u8 nonce[32], unsigned int nivel,
			 const struct sl_blob *d_pub, const struct sl_blob *d_pub_otro,
			 u8 datos[32]);
/* Lo mismo con los IDs (16 caracteres; `otro` NULL: ceros). */
void sl_datos_atestacion_ids(const u8 nonce[32], unsigned int nivel, const char *id,
			     const char *otro, u8 datos[32]);
/*
 * De una serie de aprobaciones de la autoridad (SGA1 seguidas), los PCR de
 * fase de las que tienen la firma buena: los estados de arranque en los que
 * se aceptan las claves de un dispositivo que se empareja. Devuelve cuántos.
 */
int sl_estados_aprobados(struct sl_tpm *t, const struct sl_autoridad *a,
			 const u8 *apr, size_t n, u8 (*validos)[32], int max);
/* EK del TPM: su certificado y los intermedios de NV, DER seguidos. */
int sl_exportar_ek(struct sl_tpm *t, u8 *buf, size_t cap, size_t *n);

/*
 * Estado de propiedad del dispositivo (SPEC 13.1 y 13.4), en un índice NV que
 * solo se lee y se escribe con S y que lleva un HMAC con S: root no puede
 * leerlo (para guardarlo y restaurarlo luego), ni falsificarlo, ni volver
 * atrás. Si lo borra y crea otro, el HMAC no cuadra.
 */
#define SL_NV_ESTADO		0x0181A111
#define SL_MAX_EMPAREJADOS	8
#define SL_MAX_COPIAS		28
#define SL_MAX_LIBERADAS	32
#define SL_MAX_ANULACIONES	4	/* desemparejar sin recibo (dispositivo perdido) */
#define SL_E_ESTADO		(-0x5310)	/* el estado no está o no es auténtico */
#define SL_E_LLENO		(-0x5311)	/* tabla llena */
#define SL_E_LIBERADA		(-0x5312)	/* esa copia o compra ya se liberó aquí */
#define SL_E_RECIBO		(-0x5313)	/* recibo que no vale */
#define SL_E_COPIAS		(-0x5314)	/* aún tiene copias sin devolver */
#define SL_E_CADUCADO		(-0x5315)	/* préstamo caducado */
#define SL_E_PRESTADA		(-0x5316)	/* una prestada no se copia ni se transfiere */
#define SL_MAX_PRESTAMOS	4
#define SL_E_PIN		(-0x5317)	/* PIN equivocado */
#define SL_E_BLOQUEO		(-0x5318)	/* demasiados fallos: hay que esperar */
#define SL_MAX_PIN		32
#define SL_FALLOS_PIN		3	/* a partir de aquí, esperas que se doblan */
#define SL_E_LISTA_VIEJA	(-0x5319)	/* lista de revocaciones más vieja que la vista */
#define SL_E_SIN_LISTA		(-0x531a)	/* falta cargar la lista de revocaciones */
#define SL_E_REVOCADO		(-0x531b)	/* este dispositivo está revocado */
#define SL_E_OTRO_REVOCADO	(-0x531c)	/* el otro dispositivo está revocado */
#define SL_E_LISTA		(-0x531d)	/* la lista no es de la tienda o está mal formada */

struct sl_emparejado {
	u8 id[8];		/* ID del dispositivo (primeros 8 bytes) */
	u8 nombre_k[34];	/* su K, para comprobar sus recibos */
	u8 nivel;
	u8 reservado;
};
struct sl_copia {
	u8 compra[16];		/* SHA-256 de la licencia original, 16 bytes */
	u8 serie[8];		/* número de serie de la copia */
	u8 dispositivo[8];	/* para quién */
};
/*
 * Préstamo recibido, con el reloj del TPM de este dispositivo (ms de uso). El
 * reloj puede volver atrás tras un corte (el TPM solo lo guarda en NV de vez
 * en cuando; entonces dice safe = NO): se usa el mayor visto, y cada arranque
 * nuevo con safe = NO gasta una hora del préstamo, para que cortar la luz no
 * lo alargue. Un apagado normal no gasta nada.
 */
#define SL_CASTIGO_REINICIO	(3600ull * 1000)
struct sl_prestamo {
	u8 compra[16];
	u8 serie[8];
	u8 caduca[8];		/* big-endian */
	u8 visto[8];		/* mayor reloj visto */
	u8 reset[4], restart[4];	/* último arranque visto */
	u8 castigos;		/* horas gastadas por cortes */
	u8 reservado[3];
};
struct sl_estado {
	u8 magia[4];		/* "SGE2" */
	u8 nemparejados, ncopias, nliberadas, nanulaciones;
	u8 contador[8];		/* transferencias, big-endian */
	u8 nprestados, nrecibidos, reservado[2];
	struct sl_emparejado emparejados[SL_MAX_EMPAREJADOS];
	struct sl_copia copias[SL_MAX_COPIAS];	/* las que ha dado esta llave */
	u8 liberadas[SL_MAX_LIBERADAS][8];	/* las que ya no abre este dispositivo */
	struct sl_copia prestados[SL_MAX_PRESTAMOS];	/* lo que ha prestado */
	struct sl_prestamo recibidos[SL_MAX_PRESTAMOS];	/* lo que le han prestado */
	/*
	 * PIN del dueño: HMAC(S, "signet-pin" || PIN). Sin S nadie puede probar
	 * PIN, ni fuera ni contra el TPM: solo a través del módulo, que cuenta
	 * los fallos aquí (root no puede volver atrás) y, desde el tercero,
	 * obliga a esperar 1, 2, 4… minutos de reloj del TPM. No usa la
	 * protección contra diccionario del TPM, que es común a todo el TPM.
	 */
	u8 pin[32];
	u8 pin_puesto, fallos, reservado2[2];
	u8 bloqueado_hasta[8], pin_visto[8];	/* reloj del TPM, ms */
	u8 lista[4];		/* versión más alta de la lista de revocaciones vista */
	u8 reservado3[4];
	u8 mac[32];
};

int sl_estado_leer(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		   struct sl_estado *e);
int sl_estado_escribir(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		       struct sl_estado *e);
/* Operaciones sobre el estado en memoria (luego hay que escribirlo). */
int sl_estado_emparejar(struct sl_estado *e, const u8 id[8], const u8 nombre_k[34],
			u8 nivel);
struct sl_emparejado *sl_estado_buscar(struct sl_estado *e, const u8 id[8]);
int sl_estado_anotar_copia(struct sl_estado *e, const u8 compra[16], const u8 serie[8],
			   const u8 id[8]);
int sl_estado_quitar_copia(struct sl_estado *e, const u8 serie[8], const u8 id[8]);
int sl_estado_copias_de(const struct sl_estado *e, const u8 id[8]);
int sl_estado_desemparejar(struct sl_estado *e, const u8 id[8], int sin_recibo);
int sl_estado_liberada(const struct sl_estado *e, const u8 serie[8]);
int sl_estado_liberar(struct sl_estado *e, const u8 serie[8]);

/* ID de la compra (de su licencia original) e ID del dispositivo en binario. */
void sl_id_compra(const u8 *licencia, size_t n, u8 compra[16]);
int sl_id_binario(const struct sl_blob *d_pub, u8 id[8]);
/* Etiqueta OAEP de una copia: la de las reglas y su número de serie. */
void sl_etiqueta_copia(const u8 *reglas, size_t n, const u8 serie[8],
		       u8 etiqueta[33]);

/* Recibo de liberación: "SGB1" || compra || serie || ID || firma de K. */
#define SL_TAM_RECIBO	(4 + 16 + 8 + 8 + 256)
int sl_firmar_recibo(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		     const u8 compra[16], const u8 serie[8], const u8 id[8],
		     u8 recibo[SL_TAM_RECIBO]);
int sl_verificar_recibo(struct sl_tpm *t, const struct sl_blob *k_pub,
			const u8 nombre_k[34], const u8 recibo[SL_TAM_RECIBO]);

/*
 * Operaciones de propiedad, con S, que leen y escriben el estado:
 *
 * Una copia es licencia (256) || serie (8) || compra (16): la licencia envuelta
 * para la D de otro dispositivo con la etiqueta de las reglas y la serie.
 */
#define SL_TAM_COPIA	(256 + 8 + 16)
/* Un préstamo: como una copia y su duración (ms de uso, en la etiqueta). */
#define SL_TAM_PRESTAMO	(SL_TAM_COPIA + 8)
enum { SL_VENTA = 1, SL_PRESTAMO = 2 };
/*
 * La llave (ya comprobado el otro dispositivo, una llave de otro dueño):
 * vende (su original deja de abrirse y el otro recibe una licencia original,
 * 256 bytes) o presta (su original queda bloqueado hasta que vuelva; el otro
 * recibe un préstamo de `duracion_ms` de uso). Solo si no hay copias suyas
 * fuera: hay que recogerlas antes con sus recibos.
 */
/*
 * Registro de la transferencia, firmado por la K de quien transfiere, para la
 * tienda (así sabe de quién es cada compra, y no la devuelve en una
 * recuperación a quien ya la vendió):
 *   "SGT1" || compra (16) || de (ID, 8) || a (ID, 8) || contador (8) ||
 *   tipo (1) || 0 0 0 || duración (8) || firma de K (256)
 * firmado sobre H("signet-transferencia" || todo lo anterior salvo "SGT1").
 */
#define SL_TAM_REGISTRO	(4 + 16 + 8 + 8 + 8 + 1 + 3 + 8 + 256)
int sl_transferir(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		  const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		  const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		  const u8 *licencia, size_t nlicencia, const u8 *reglas, size_t nreglas,
		  const struct sl_blob *d_pub_r, int tipo, u64 duracion_ms,
		  u8 *salida, size_t *nsalida, u8 registro[SL_TAM_REGISTRO]);
/*
 * La llave: recoge copias (o un préstamo devuelto) con los recibos del otro
 * dispositivo. Un préstamo devuelto le desbloquea el original.
 */
int sl_recoger(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
	       const struct sl_blob *d_pub_b, const struct sl_blob *k_pub_b,
	       const u8 *recibos, size_t nrecibos);
/* PIN: ponerlo (si ya hay uno, hace falta el viejo) y comprobarlo. Sin PIN
 * puesto, sl_pin_comprobar no pide nada. */
int sl_pin_poner(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		 const u8 *nuevo, size_t nnuevo, const u8 *viejo, size_t nviejo);
int sl_pin_comprobar(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const u8 *pin, size_t npin);
/* ¿Hay PIN puesto? (lee el estado) */
int sl_pin_puesto(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO]);

/*
 * Lista de revocaciones de la tienda (SPEC 13.6):
 *   "SGL1" || versión (u32) || n (u32) || n IDs de dispositivo (8 bytes, en
 *   orden estrictamente creciente) || firma (256)
 * firmada por la tienda (RSASSA-PKCS1-v1_5, SHA-256) sobre
 *   "signet-revocaciones" || SHA-256(versión || n || IDs).
 * La versión más alta vista se guarda en el estado: no se vuelve atrás.
 */
#define SL_MAX_REVOCADOS	4096
#define SL_TAM_LISTA(n)		(12 + 8 * (size_t)(n) + 256)
struct sl_lista {
	u32 version, n;
	const u8 *ids;		/* n x 8, dentro del búfer leído */
	u8 resumen[32];		/* lo que firma la tienda */
	const u8 *firma;
};
int sl_leer_lista(const u8 *b, size_t n, struct sl_lista *l);
/* Comprueba la firma con la clave de la tienda y que no es más vieja que la
 * vista; si es más nueva, la apunta en el estado (con S). */
int sl_aceptar_lista(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const struct sl_autoridad *tienda, const struct sl_lista *l);
int sl_lista_tiene(const struct sl_lista *l, const u8 id[8]);
/*
 * Antes de una operación de propiedad: si el estado ha visto alguna lista,
 * tiene que estar cargada `l` (NULL si no) y no ser más vieja; ni este
 * dispositivo (`propio`) ni el otro (`otro`, o NULL) pueden estar en ella.
 */
int sl_comprobar_revocaciones(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
			      const struct sl_lista *l, const u8 propio[8],
			      const u8 *otro);
/* La versión mínima de la lista que exigen unas reglas (bytes 20 a 23). */
u32 sl_reglas_lista(const u8 *reglas, size_t n);

/* Reloj del TPM (ms de uso), resetCount, restartCount y safe, autenticados. */
int sl_reloj(struct sl_tpm *t, u64 *ms, u32 *reset, u32 *restart, int *seguro);
/* La llave: (ya comprobado el dispositivo) lo anota y le copia la licencia. */
int sl_copiar_para(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		   const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		   const u8 *licencia, size_t nlicencia, const u8 *reglas, size_t nreglas,
		   const struct sl_blob *d_pub_b, const u8 nombre_k_b[34], u8 nivel_b,
		   u8 copia[SL_TAM_COPIA]);
/* Abre una licencia (original, 256 bytes, o copia) si no se liberó aquí. */
int sl_abrir_licencia(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		      const struct sl_blob *d_pub, const struct sl_blob *d_priv,
		      const u8 *licencia, size_t nlicencia, const u8 *reglas, size_t nreglas,
		      u8 *clave, size_t cap, size_t *nclave);
/* El dispositivo: libera su copia (ya no la abre) y firma el recibo con K. */
int sl_liberar_copia(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		     const struct sl_blob *k_pub, const struct sl_blob *k_priv,
		     const struct sl_blob *d_pub, const u8 copia[SL_TAM_COPIA],
		     u8 recibo[SL_TAM_RECIBO]);
/* La llave: desempareja un dispositivo con los recibos de sus copias o, si se
 * perdió, sin ellos (un número limitado de veces). */
int sl_desemparejar(struct sl_tpm *t, const u8 secreto[SL_TAM_SECRETO],
		    const struct sl_blob *d_pub_b, const struct sl_blob *k_pub_b,
		    const u8 *recibos, size_t nrecibos, int sin_recibo);

/* Etiqueta OAEP de las reglas: hex(SHA-256(reglas)[:16]) + '\0' (33 bytes). */
#define SL_TAM_ETIQUETA 33
void sl_etiqueta_reglas(const u8 *reglas, size_t n, u8 etiqueta[SL_TAM_ETIQUETA]);

#endif
