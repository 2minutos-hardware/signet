/* SPDX-License-Identifier: GPL-2.0 */
#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include <signet_ta.h>

#define TA_UUID			SIGNET_TA_UUID
#define TA_FLAGS		TA_FLAG_EXEC_DDR
#define TA_STACK_SIZE		(16 * 1024)
#define TA_DATA_SIZE		(256 * 1024)
#define TA_VERSION		"0.1"
#define TA_DESCRIPTION		"Reproductor .signet de nivel N1 (prototipo)"

#endif
