/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SIGNET_ID_H
#define SIGNET_ID_H

#include "signet_plat.h"

void sl_a_hex(const u8 *b, size_t n, char *s);
/* ID del dispositivo a partir del módulo RSA-2048 (big-endian). */
int sl_id_de_modulo(const u8 modulo[256], char id[17]);

#endif
