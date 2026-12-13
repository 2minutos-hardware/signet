// SPDX-License-Identifier: GPL-2.0
/*
 * Aplicación segura (TA) de .signet para OP-TEE: el reproductor de nivel N1.
 *
 * Corre en el mundo seguro (TrustZone). La clave del dispositivo se crea aquí
 * y se guarda en el almacenamiento seguro de OP-TEE; la clave de la canción y
 * el audio en claro nunca salen de aquí. El Linux del mundo normal solo
 * transporta datos cifrados y no hace falta confiar en él: ni Secure Boot ni
 * lockdown ni PCR.
 *
 * El audio descifrado y marcado sale por la UART segura (el «DAC»), que el
 * mundo normal no puede leer. Va en líneas "SIGNET-PCM:<base64>" mezcladas con
 * el registro de OP-TEE; n1/vm/dac.py las separa y escribe el WAV.
 */
#include <stdio.h>
#include <string.h>
#include <tee_internal_api.h>
#include <trace.h>

#include <signet_ta.h>
#include "signet_flac.h"
#include "signet_id.h"
#include "signet_marca.h"

#define NOMBRE_CLAVE	"dispositivo"
#define TAM_REGLAS	24
#define NIVEL_N1	2
#define TAM_NONCE	12
#define TAM_ETIQ	16
#define REGLAS_FLAC	0x04	/* indicador de las reglas: códec FLAC */
#define REGLAS_INDICADORES 0x07

struct sesion {
	bool abierta;
	TEE_OperationHandle gcm;
	uint32_t canales, frecuencia, mpt, ntramas, siguiente;
	char id[17];
	struct sl_marca marca;
	void *mem_marca;	/* trabajo de la marca (sl_marca_memoria) */
	uint8_t *cola;		/* el final de la canción que la marca retiene */
	uint8_t *pcm;
	bool flac;
	uint8_t *entrada;	/* copia segura de la trama cifrada (la memoria del
				 * parámetro la comparte el mundo normal) */
	size_t tam_entrada;
	uint8_t *trama;		/* FLAC: la trama entera, ya descifrada */
	s32 *trabajo;		/* FLAC: canales * mpt */
};

/* -- Plataforma del núcleo común (n2/modulo): solo hace falta SHA-256 ------- */
void sl_sha256(const u8 *datos, size_t n, u8 salida[32])
{
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	size_t len = 32;

	if (TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0))
		TEE_Panic(0);
	if (TEE_DigestDoFinal(op, datos, n, salida, &len))
		TEE_Panic(0);
	TEE_FreeOperation(op);
}

/* -- Clave del dispositivo ---------------------------------------------------- */
static TEE_Result abrir_clave(TEE_ObjectHandle *clave)
{
	return TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, NOMBRE_CLAVE,
					sizeof(NOMBRE_CLAVE) - 1,
					TEE_DATA_FLAG_ACCESS_READ, clave);
}

static TEE_Result dar_modulo(TEE_ObjectHandle clave, TEE_Param *p)
{
	size_t n = p->memref.size;
	TEE_Result r;

	r = TEE_GetObjectBufferAttribute(clave, TEE_ATTR_RSA_MODULUS,
					 p->memref.buffer, &n);
	p->memref.size = n;
	return r;
}

static TEE_Result aprovisionar(uint32_t tipos, TEE_Param p[4])
{
	TEE_ObjectHandle tmp = TEE_HANDLE_NULL, clave = TEE_HANDLE_NULL;
	TEE_Result r;

	if (tipos != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE,
				     TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;
	if (abrir_clave(&clave) == TEE_SUCCESS) {
		TEE_CloseObject(clave);
		EMSG("signet: el dispositivo ya está aprovisionado");
		return TEE_ERROR_ACCESS_CONFLICT;
	}
	r = TEE_AllocateTransientObject(TEE_TYPE_RSA_KEYPAIR, 2048, &tmp);
	if (!r)
		r = TEE_GenerateKey(tmp, 2048, NULL, 0);	/* e = 65537 */
	if (!r)
		r = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE, NOMBRE_CLAVE,
					       sizeof(NOMBRE_CLAVE) - 1,
					       TEE_DATA_FLAG_ACCESS_READ, tmp,
					       NULL, 0, &clave);
	TEE_FreeTransientObject(tmp);
	if (r)
		return r;
	r = dar_modulo(clave, &p[0]);
	TEE_CloseObject(clave);
	IMSG("signet: dispositivo N1 aprovisionado; la clave privada no sale del TEE");
	return r;
}

static TEE_Result publica(uint32_t tipos, TEE_Param p[4])
{
	TEE_ObjectHandle clave;
	TEE_Result r;

	if (tipos != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE,
				     TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;
	r = abrir_clave(&clave);
	if (r)
		return r;
	r = dar_modulo(clave, &p[0]);
	TEE_CloseObject(clave);
	return r;
}

/* -- Salida por el «DAC» (la UART segura) --------------------------------------- */
static void dac_linea(const char *s)
{
	trace_ext_puts(s);
}

static void dac_pcm(const uint8_t *b, size_t n)
{
	static const char t[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	static const char prefijo[] = "SIGNET-PCM:";
	char linea[sizeof(prefijo) + 1024 + 2];	/* 768 bytes -> 1024 caracteres */
	size_t i, j;

	while (n) {
		size_t m = n < 768 ? n : 768;

		memcpy(linea, prefijo, sizeof(prefijo) - 1);
		j = sizeof(prefijo) - 1;
		for (i = 0; i < m; i += 3) {
			uint32_t v = (uint32_t)b[i] << 16 |
				     (i + 1 < m ? (uint32_t)b[i + 1] << 8 : 0) |
				     (i + 2 < m ? b[i + 2] : 0);

			linea[j++] = t[(v >> 18) & 63];
			linea[j++] = t[(v >> 12) & 63];
			linea[j++] = i + 1 < m ? t[(v >> 6) & 63] : '=';
			linea[j++] = i + 2 < m ? t[v & 63] : '=';
		}
		linea[j++] = '\n';
		linea[j] = '\0';
		dac_linea(linea);
		b += m;
		n -= m;
	}
}

/* -- Reproducir ------------------------------------------------------------------ */
static void cerrar_cancion(struct sesion *s)
{
	if (s->gcm != TEE_HANDLE_NULL)
		TEE_FreeOperation(s->gcm);
	s->gcm = TEE_HANDLE_NULL;
	if (s->pcm)
		TEE_Free(s->pcm);
	if (s->trama)
		TEE_Free(s->trama);
	if (s->entrada)
		TEE_Free(s->entrada);
	s->entrada = NULL;
	if (s->mem_marca)
		TEE_Free(s->mem_marca);
	if (s->cola)
		TEE_Free(s->cola);
	s->mem_marca = NULL;
	s->cola = NULL;
	if (s->trabajo)
		TEE_Free(s->trabajo);
	s->pcm = NULL;
	s->trama = NULL;
	s->trabajo = NULL;
	s->abierta = false;
}

static uint32_t be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static TEE_Result abrir(struct sesion *s, uint32_t tipos, TEE_Param p[4])
{
	TEE_ObjectHandle clave = TEE_HANDLE_NULL, aes = TEE_HANDLE_NULL;
	TEE_OperationHandle rsa = TEE_HANDLE_NULL;
	TEE_ObjectInfo info;
	TEE_Attribute at;
	uint8_t et[33], h[32], k[256], modulo[256], w[256];
	size_t nk = sizeof(k), nmod = sizeof(modulo), nw = sizeof(w);
	const uint8_t *r;
	char linea[96];
	TEE_Result res;

	/* licencia, reglas y la clave de marca cifrada para este dispositivo */
	if (tipos != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_INPUT,
				     TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_NONE) ||
	    p[1].memref.size != TAM_REGLAS || p[0].memref.size > 512 ||
	    p[2].memref.size > 512)
		return TEE_ERROR_BAD_PARAMETERS;
	cerrar_cancion(s);

	r = p[1].memref.buffer;
	if (memcmp(r, "SGR1", 4) || r[4] != 1 || r[5] > NIVEL_N1)
		return TEE_ERROR_BAD_FORMAT;
	s->flac = r[6] & REGLAS_FLAC;
	s->canales = r[7];
	s->frecuencia = be32(r + 8);
	s->mpt = be32(r + 12);
	s->ntramas = be32(r + 16);
	if (s->canales < 1 || s->canales > 8 || s->mpt < 1 || s->mpt > 48000 ||
	    !s->ntramas || (r[6] & ~REGLAS_INDICADORES) ||
	    (s->flac && s->mpt > SL_FLAC_MAX_BLOQUE))
		return TEE_ERROR_BAD_FORMAT;

	/* Etiqueta OAEP = hex(SHA-256(reglas)[:16]) + '\0', como en N2 y Python. */
	sl_sha256(r, TAM_REGLAS, h);
	sl_a_hex(h, 16, (char *)et);

	res = abrir_clave(&clave);
	if (res) {
		EMSG("signet: el dispositivo no está aprovisionado");
		return res;
	}
	TEE_GetObjectInfo1(clave, &info);
	res = TEE_GetObjectBufferAttribute(clave, TEE_ATTR_RSA_MODULUS, modulo, &nmod);
	if (!res && (nmod != 256 || sl_id_de_modulo(modulo, s->id)))
		res = TEE_ERROR_BAD_STATE;
	if (!res)
		res = TEE_AllocateOperation(&rsa, TEE_ALG_RSAES_PKCS1_OAEP_MGF1_SHA256,
					    TEE_MODE_DECRYPT, info.maxObjectSize);
	if (!res)
		res = TEE_SetOperationKey(rsa, clave);
	TEE_CloseObject(clave);
	if (!res) {
		TEE_InitRefAttribute(&at, TEE_ATTR_RSA_OAEP_LABEL, et, sizeof(et));
		res = TEE_AsymmetricDecrypt(rsa, &at, 1, p[0].memref.buffer,
					    p[0].memref.size, k, &nk);
		if (res)
			EMSG("signet: la licencia no es para este dispositivo o sus reglas han sido modificadas");
	}
	/* La clave de marca W (SPEC 6.4): sin ella no se reproduce. */
	if (!res) {
		TEE_InitRefAttribute(&at, TEE_ATTR_RSA_OAEP_LABEL, "signet-marca", 13);
		res = TEE_AsymmetricDecrypt(rsa, &at, 1, p[2].memref.buffer,
					    p[2].memref.size, w, &nw);
		if (res || nw != 32) {
			EMSG("signet: falta la clave de marca de este dispositivo, o no es suya");
			res = res ?: TEE_ERROR_BAD_FORMAT;
		}
	}
	if (rsa != TEE_HANDLE_NULL)
		TEE_FreeOperation(rsa);
	if (!res && nk != 32)
		res = TEE_ERROR_BAD_FORMAT;

	if (!res)
		res = TEE_AllocateTransientObject(TEE_TYPE_AES, 256, &aes);
	if (!res) {
		TEE_InitRefAttribute(&at, TEE_ATTR_SECRET_VALUE, k, 32);
		res = TEE_PopulateTransientObject(aes, &at, 1);
	}
	if (!res)
		res = TEE_AllocateOperation(&s->gcm, TEE_ALG_AES_GCM, TEE_MODE_DECRYPT, 256);
	if (!res)
		res = TEE_SetOperationKey(s->gcm, aes);
	if (aes != TEE_HANDLE_NULL)
		TEE_FreeTransientObject(aes);
	TEE_MemFill(k, 0, sizeof(k));
	if (!res) {
		s->pcm = TEE_Malloc((size_t)s->mpt * s->canales * 2, TEE_MALLOC_FILL_ZERO);
		if (s->flac) {
			s->trama = TEE_Malloc(SL_FLAC_MAX_TRAMA(s->canales, s->mpt),
					      TEE_MALLOC_FILL_ZERO);
			s->trabajo = TEE_Malloc((size_t)s->mpt * s->canales * sizeof(s32),
						TEE_MALLOC_FILL_ZERO);
		}
		s->tam_entrada = TAM_NONCE + 1 + TAM_ETIQ +
				 (s->flac ? SL_FLAC_MAX_TRAMA(s->canales, s->mpt) :
					    (size_t)s->mpt * s->canales * 2);
		s->entrada = TEE_Malloc(s->tam_entrada, TEE_MALLOC_FILL_ZERO);
		s->mem_marca = TEE_Malloc(sl_marca_memoria(s->canales), TEE_MALLOC_FILL_ZERO);
		s->cola = TEE_Malloc((size_t)SL_MARCA_RETARDO * s->canales * 2, TEE_MALLOC_FILL_ZERO);
		if (!s->pcm || !s->entrada || !s->mem_marca || !s->cola ||
		    (s->flac && (!s->trama || !s->trabajo)))
			res = TEE_ERROR_OUT_OF_MEMORY;
	}
	if (res) {
		TEE_MemFill(w, 0, sizeof(w));
		cerrar_cancion(s);
		return res;
	}
	sl_marca_iniciar(&s->marca, w, s->canales, s->mem_marca);
	TEE_MemFill(w, 0, sizeof(w));
	s->siguiente = 0;
	s->abierta = true;
	snprintf(linea, sizeof(linea), "SIGNET-DAC: INICIO %u %u %s\n",
		 s->frecuencia, s->canales, s->id);
	dac_linea(linea);
	IMSG("signet: sonando en el DAC seguro (nivel N1, dispositivo %s)", s->id);
	return TEE_SUCCESS;
}

static TEE_Result trama(struct sesion *s, uint32_t tipos, TEE_Param p[4])
{
	const uint8_t *t;
	size_t n = p[0].memref.size, ct, lleno, salida;
	uint8_t aad[4];
	TEE_Result res;

	if (tipos != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_NONE,
				     TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;
	if (!s->abierta)
		return TEE_ERROR_BAD_STATE;
	if (s->siguiente >= s->ntramas)
		return TEE_ERROR_OVERFLOW;
	lleno = (size_t)s->mpt * s->canales * 2;
	if (n > s->tam_entrada)
		return TEE_ERROR_BAD_PARAMETERS;
	TEE_MemMove(s->entrada, p[0].memref.buffer, n);
	t = s->entrada;
	aad[0] = s->siguiente >> 24;
	aad[1] = s->siguiente >> 16;
	aad[2] = s->siguiente >> 8;
	aad[3] = s->siguiente;
	if (s->flac) {
		/*
		 * nonce || h || cabecera FLAC (h bytes, en claro) || resto cifrado
		 * || etiqueta. AAD: índice || cabecera FLAC.
		 */
		size_t maxt = SL_FLAC_MAX_TRAMA(s->canales, s->mpt);
		uint8_t h;
		int m;

		if (n < TAM_NONCE + 1 + 10 + TAM_ETIQ || n > TAM_NONCE + 1 + maxt + TAM_ETIQ)
			return TEE_ERROR_BAD_PARAMETERS;
		h = t[TAM_NONCE];
		if (h < 6 || h > 16 || TAM_NONCE + 1 + (size_t)h + TAM_ETIQ > n)
			return TEE_ERROR_BAD_PARAMETERS;
		ct = n - TAM_NONCE - 1 - h - TAM_ETIQ;
		res = TEE_AEInit(s->gcm, t, TAM_NONCE, TAM_ETIQ * 8, sizeof(aad) + h, ct);
		if (res)
			return res;
		TEE_AEUpdateAAD(s->gcm, aad, sizeof(aad));
		TEE_AEUpdateAAD(s->gcm, t + TAM_NONCE + 1, h);
		TEE_MemMove(s->trama, t + TAM_NONCE + 1, h);	/* de la copia segura */
		salida = maxt - h;
		res = TEE_AEDecryptFinal(s->gcm, t + TAM_NONCE + 1 + h, ct, s->trama + h, &salida,
					 (void *)(t + n - TAM_ETIQ), TAM_ETIQ);
		if (!res) {
			m = sl_flac_trama(s->trama, h + salida, s->frecuencia, s->canales,
					  s->trabajo, (s16 *)(void *)s->pcm, s->mpt);
			TEE_MemFill(s->trama, 0, maxt);
			TEE_MemFill(s->trabajo, 0, (size_t)s->mpt * s->canales * sizeof(s32));
			if (m < 0 || ((uint32_t)m != s->mpt && s->siguiente != s->ntramas - 1)) {
				EMSG("signet: la trama %u no es FLAC válido para estas reglas",
				     s->siguiente);
				TEE_MemFill(s->pcm, 0, lleno);
				return TEE_ERROR_BAD_FORMAT;
			}
			salida = (size_t)m * 2 * s->canales;
		}
	} else {
		if (n < TAM_NONCE + TAM_ETIQ + 2 || n > TAM_NONCE + lleno + TAM_ETIQ)
			return TEE_ERROR_BAD_PARAMETERS;
		ct = n - TAM_NONCE - TAM_ETIQ;
		if (ct % (2 * s->canales) || (ct != lleno && s->siguiente != s->ntramas - 1))
			return TEE_ERROR_BAD_PARAMETERS;
		res = TEE_AEInit(s->gcm, t, TAM_NONCE, TAM_ETIQ * 8, sizeof(aad), ct);
		if (res)
			return res;
		TEE_AEUpdateAAD(s->gcm, aad, sizeof(aad));
		salida = lleno;
		res = TEE_AEDecryptFinal(s->gcm, t + TAM_NONCE, ct, s->pcm, &salida,
					 (void *)(t + TAM_NONCE + ct), TAM_ETIQ);
	}
	if (res) {
		EMSG("signet: la trama %u no supera la verificación (modificada o fuera de orden)",
		     s->siguiente);
		TEE_MemFill(s->pcm, 0, lleno);
		if (s->trama)
			TEE_MemFill(s->trama, 0, SL_FLAC_MAX_TRAMA(s->canales, s->mpt));
		return TEE_ERROR_MAC_INVALID;
	}
	/* s->pcm viene de TEE_Malloc: alineado para s16. */
	sl_marca_aplicar(&s->marca, (s16 *)(void *)s->pcm, salida / (2 * s->canales));
	dac_pcm(s->pcm, salida);
	TEE_MemFill(s->pcm, 0, lleno);
	if (s->siguiente == s->ntramas - 1) {
		/* la marca va SL_MARCA_RETARDO muestras por detrás: el final */
		sl_marca_terminar(&s->marca, (s16 *)(void *)s->cola);
		dac_pcm(s->cola, (size_t)SL_MARCA_RETARDO * s->canales * 2);
		TEE_MemFill(s->cola, 0, (size_t)SL_MARCA_RETARDO * s->canales * 2);
	}
	s->siguiente++;
	if (s->siguiente == s->ntramas)
		dac_linea("SIGNET-DAC: FIN\n");
	return TEE_SUCCESS;
}

/* -- Puntos de entrada --------------------------------------------------------- */
TEE_Result TA_CreateEntryPoint(void)
{
	return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t tipos, TEE_Param p[4], void **ctx)
{
	struct sesion *s = TEE_Malloc(sizeof(*s), TEE_MALLOC_FILL_ZERO);

	(void)tipos;
	(void)p;
	if (!s)
		return TEE_ERROR_OUT_OF_MEMORY;
	s->gcm = TEE_HANDLE_NULL;
	*ctx = s;
	return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *ctx)
{
	struct sesion *s = ctx;

	cerrar_cancion(s);
	TEE_Free(s);
}

TEE_Result TA_InvokeCommandEntryPoint(void *ctx, uint32_t cmd, uint32_t tipos,
				      TEE_Param p[4])
{
	struct sesion *s = ctx;

	switch (cmd) {
	case SIGNET_CMD_APROVISIONAR:
		return aprovisionar(tipos, p);
	case SIGNET_CMD_PUBLICA:
		return publica(tipos, p);
	case SIGNET_CMD_ABRIR:
		return abrir(s, tipos, p);
	case SIGNET_CMD_TRAMA:
		return trama(s, tipos, p);
	case SIGNET_CMD_CERRAR:
		cerrar_cancion(s);
		return TEE_SUCCESS;
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}
}
