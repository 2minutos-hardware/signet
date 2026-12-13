/* SPDX-License-Identifier: GPL-2.0 */
#ifndef FUZZ_H
#define FUZZ_H
#include "signet_plat.h"
struct fuzz_tpm {
	const u8 *datos;
	size_t n, pos;
};
#endif
