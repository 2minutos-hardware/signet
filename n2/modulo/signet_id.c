// SPDX-License-Identifier: GPL-2.0
/*
 * ID de un dispositivo .signet: SHA-256 del SubjectPublicKeyInfo DER de su
 * clave RSA-2048 (exponente 65537), primeros 8 bytes en hexadecimal.
 * Es el mismo en N2 (signet.ko), N1 (la TA de OP-TEE) y Python.
 */
#include "signet_id.h"

void sl_a_hex(const u8 *b, size_t n, char *s)
{
	static const char h[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < n; i++) {
		s[2 * i] = h[b[i] >> 4];
		s[2 * i + 1] = h[b[i] & 15];
	}
	s[2 * n] = '\0';
}

int sl_id_de_modulo(const u8 modulo[256], char id[17])
{
	static const u8 prefijo[] = {
		0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
		0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03,
		0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82,
		0x01, 0x01, 0x00,
	};
	static const u8 sufijo[] = { 0x02, 0x03, 0x01, 0x00, 0x01 };
	u8 der[sizeof(prefijo) + 256 + sizeof(sufijo)], h[32];

	if (!(modulo[0] & 0x80))	/* el DER fijo supone 2048 bits exactos */
		return -1;
	memcpy(der, prefijo, sizeof(prefijo));
	memcpy(der + sizeof(prefijo), modulo, 256);
	memcpy(der + sizeof(prefijo) + 256, sufijo, sizeof(sufijo));
	sl_sha256(der, sizeof(der), h);
	sl_a_hex(h, 8, id);
	return 0;
}
