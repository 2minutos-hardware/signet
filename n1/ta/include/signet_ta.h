/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interfaz entre el cliente del mundo normal (n1/cliente) y la aplicación
 * segura de .signet que corre en OP-TEE (n1/ta).
 *
 * Como en N2, nada de lo que vuelve al mundo normal es secreto: la clave del
 * dispositivo, la de la canción y el audio en claro no salen de la TA. El
 * audio sale por la UART segura, que hace de DAC: es un periférico que solo
 * ve el mundo seguro (en un SoC real, la interfaz de audio I2S/SAI asignada
 * al mundo seguro).
 */
#ifndef SIGNET_TA_H
#define SIGNET_TA_H

/* 5e110000-5e11-4a00-8000-000000000001 */
#define SIGNET_TA_UUID \
	{ 0x5e110000, 0x5e11, 0x4a00, \
	  { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } }

/* Crea la clave del dispositivo dentro del TEE.  [out] memref: módulo RSA */
#define SIGNET_CMD_APROVISIONAR	0
/* [out] memref: módulo RSA de la clave ya creada */
#define SIGNET_CMD_PUBLICA	1
/* [in] memref licencia, [in] memref reglas (24 bytes) */
#define SIGNET_CMD_ABRIR		2
/* [in] memref trama (nonce || cifrado || etiqueta GCM) */
#define SIGNET_CMD_TRAMA		3
/* Fin de la canción */
#define SIGNET_CMD_CERRAR	4

#endif
