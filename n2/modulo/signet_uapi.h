/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Interfaz de /dev/signet con el espacio de usuario.
 *
 * Por diseño, nada de lo que sale por aquí es secreto: los blobs van cifrados
 * por el TPM y el módulo devuelve como mucho un estado. La clave de la canción
 * y el audio en claro no salen nunca del kernel. signet/n2.py replica estas
 * estructuras con ctypes.
 */
#ifndef SIGNET_UAPI_H
#define SIGNET_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

struct signet_blob {
	__u64 ptr;	/* dirección en espacio de usuario */
	__u32 len;	/* entrada: bytes; salida (aprovisionar): bytes escritos */
	__u32 cap;	/* salida (aprovisionar): tamaño del búfer */
};

#define SIGNET_TAM_ID		24
#define SIGNET_TAM_MOTIVO	160

struct signet_estado {
	__u32 nivel;		/* 0 = N3, 1 = N2 (lockdown confidentiality) */
	__u32 secreto_cargado;
	__u32 cerrado;		/* fase cerrada ("leave-initrd") en este arranque */
	__u32 sonando;		/* este descriptor tiene una canción abierta */
	__u32 version;		/* versión de la aprobación con la que se abrió S */
	__u32 medidas_incompletas;	/* el firmware no midió el arranque (PCR 7, 11 o 14 a cero) */
	char id[SIGNET_TAM_ID];	/* ID del dispositivo de la canción abierta */
	char motivo[SIGNET_TAM_MOTIVO];	/* resultado de la última operación */
};

/* Salida: los blobs de D, K y O (cifrados por el TPM). */
struct signet_aprovisionar {
	struct signet_blob d_pub, d_priv, k_pub, k_priv, o_pub, o_priv;
	/* Datos de creación y tickets de D y K, para atestar (emparejamiento). */
	struct signet_blob d_crea, d_ticket, k_crea, k_ticket;
};

/* Desprecinta S con una aprobación local ("SGL1", 300 bytes). */
struct signet_cargar {
	struct signet_blob k_pub, k_priv, o_pub, o_priv, local;
};

/*
 * Comprueba una aprobación genérica de la autoridad ("SGA1", 296 bytes) y
 * devuelve la aprobación local que la sustituye en este dispositivo. Necesita
 * S cargado (sirve también después de cerrar la fase: así se aprueba una UKI
 * nueva antes de reiniciar con ella).
 */
struct signet_convertir {
	struct signet_blob k_pub, k_priv, aprobacion;
	struct signet_blob local;	/* salida, 300 bytes */
};

/*
 * Aplica una revocación de la autoridad ("SGV1", 264 bytes): sube el contador
 * NV para que las aprobaciones de versiones anteriores dejen de valer. Solo
 * desde un arranque con una versión igual o posterior a la revocada.
 */
struct signet_revocar {
	struct signet_blob revocacion;
};

struct signet_abrir {
	struct signet_blob d_pub, d_priv, licencia, reglas;
	/* La clave de marca del dispositivo, cifrada para su D (SPEC 6.4): sin
	 * ella no se reproduce. */
	struct signet_blob marca;
	__u32 tarjeta;		/* /dev/snd/pcmC<tarjeta>D<dispositivo>p */
	__u32 dispositivo;
	/*
	 * Bluetooth (A2DP), si bt_fd >= 0: el canal L2CAP de audio ya conectado
	 * (el que da BlueZ con MediaTransport1.Acquire). El módulo codifica SBC
	 * (bt_bitpool; 0: 53) y envía los paquetes él mismo. Solo si las reglas
	 * permiten Bluetooth, y nunca por un controlador virtual (hci_vhci).
	 */
	__s32 bt_fd;
	__u16 bt_mtu;		/* 0: el del canal */
	__u8 bt_bitpool;
	__u8 relleno;
};

#define SIGNET_IOC_ESTADO	_IOR('S', 1, struct signet_estado)
#define SIGNET_IOC_APROVISIONAR	_IOWR('S', 2, struct signet_aprovisionar)
#define SIGNET_IOC_CARGAR	_IOW('S', 3, struct signet_cargar)
#define SIGNET_IOC_CERRAR	_IO('S', 4)
#define SIGNET_IOC_ABRIR		_IOW('S', 5, struct signet_abrir)
/* Marca el comienzo del initramfs: extiende el PCR 11 con "enter-initrd". */
#define SIGNET_IOC_ENTRAR	_IO('S', 6)
/* Como ENTRAR, pero "enter-initrd" ya lo ha medido systemd-pcrphase: no se
 * extiende otra vez, y CERRAR tampoco extiende "leave-initrd" (lo hace
 * systemd al salir del initrd). */
#define SIGNET_IOC_ENTRAR_SYSTEMD _IO('S', 9)

/*
 * Tras una actualización de dbx, y antes de reiniciar: con S cargado, el módulo
 * calcula él mismo el PCR 7 que habrá (registro de eventos del firmware y dbx
 * actual) y devuelve otro O sellado para ese PCR 7. Si dbx no ha cambiado,
 * nuevo_pub.len = 0.
 */
struct signet_resellar {
	struct signet_blob k_pub, o_pub;		/* entrada */
	struct signet_blob nuevo_pub, nuevo_priv;	/* salida */
};
#define SIGNET_IOC_RESELLAR	_IOWR('S', 10, struct signet_resellar)

/*
 * Autoaprobación: una UKI firmada (Authenticode) por la fundación, cuya clave
 * va compilada en el módulo, se aprueba sin la autoridad: el módulo calcula su
 * PCR 11 y toma la versión de su sección ".signet". Necesita S. Devuelve la
 * aprobación local (300 bytes).
 */
struct signet_aprobar_uki {
	struct signet_blob k_pub, k_priv;
	__u64 uki;		/* la UKI entera, en espacio de usuario */
	__u64 tam_uki;
	struct signet_blob local;	/* salida */
};
#define SIGNET_IOC_APROBAR_UKI	_IOWR('S', 11, struct signet_aprobar_uki)

/*
 * Intermedios de la cadena de la EK que no están en el TPM (DER seguidos,
 * hasta 16 KiB): por ejemplo, el de AMD y el de Microsoft para Pluton. No hace
 * falta fiarse de ellos: se comprueban con la cadena hasta una raíz compilada.
 */
#define SIGNET_IOC_INTERMEDIOS	_IOW('S', 12, struct signet_blob)

/*
 * Emparejamiento (SPEC 13.2 y 13.3). La llave L le pone un reto al
 * dispositivo B; B lo resuelve; L comprueba la atestación y le hace a B una
 * copia de cada licencia, sin que la clave de la canción salga del kernel.
 */
#define SIGNET_TAM_RETO		302	/* reto, EK de B, nombre de K_B y su MAC */
#define SIGNET_TAM_ATESTACION	1060
#define SIGNET_TAM_COPIA	280	/* licencia (256), serie (8), compra (16) */
#define SIGNET_TAM_RECIBO	292

/* EK de este TPM: su certificado y su cadena (DER seguidos). */
#define SIGNET_IOC_IDENTIDAD	_IOWR('S', 13, struct signet_blob)

/*
 * Lista de revocaciones de la tienda (SGD1, SPEC 13.6), con S: el módulo
 * comprueba su firma con la clave de la tienda que lleva compilada, no acepta
 * una más vieja que la ya vista (lo apunta en el estado del TPM) y la guarda
 * hasta el próximo arranque. Hace falta para abrir las compras que la exigen
 * y, si ya se vio alguna, para las operaciones de propiedad.
 */
#define SIGNET_IOC_REVOCACIONES	_IOW('S', 23, struct signet_blob)

/* L (con S): comprueba la EK de B y le pone un reto, firmado con S. */
struct signet_reto {
	struct signet_blob identidad_b, k_pub_b;
	struct signet_blob reto;	/* salida */
};
#define SIGNET_IOC_RETO		_IOWR('S', 14, struct signet_reto)

/*
 * (con S): resuelve el reto y atestigua sus claves, con su nivel real. Quien
 * va a recibir (para_otro = 1) solo atestigua para el que acaba de comprobar
 * con COMPROBAR en este mismo descriptor (en el último minuto), y la
 * atestación lleva su ID: no vale para nadie más. Quien envía, para_otro = 0.
 */
struct signet_atestar {
	struct signet_blob reto, k_pub, k_priv, d_pub, d_priv;
	struct signet_blob d_crea, d_ticket, k_crea, k_ticket;
	struct signet_blob atestacion;	/* salida */
	__u32 para_otro;
	__u32 relleno;
};
#define SIGNET_IOC_ATESTAR	_IOWR('S', 15, struct signet_atestar)

/*
 * Quien va a recibir (con S): comprueba a quien envía, con la atestación que
 * este dio para un reto suyo (RETO de este dispositivo): que es un
 * dispositivo Signet de verdad y que ni él ni este están revocados.
 */
struct signet_comprobar {
	struct signet_blob reto, k_pub_o, d_pub_o, d_crea_o, k_crea_o, atestacion;
	struct signet_blob aprobaciones;	/* SGA1 seguidas */
	struct signet_blob d_pub;		/* la de este dispositivo */
	__u32 nivel_o;
	__u32 relleno;
};
#define SIGNET_IOC_COMPROBAR	_IOW('S', 24, struct signet_comprobar)

/*
 * L (con S): comprueba la atestación de B (contra un reto suyo y los estados de
 * arranque de las aprobaciones de la autoridad) y copia una licencia para B.
 */
struct signet_copiar {
	struct signet_blob reto, k_pub_b, d_pub_b, d_crea_b, k_crea_b, atestacion;
	struct signet_blob aprobaciones;	/* SGA1 seguidas */
	struct signet_blob d_pub, d_priv, licencia, reglas;
	__u32 nivel_b;
	__u32 relleno;
	struct signet_blob copia;	/* salida: SIGNET_TAM_COPIA bytes */
};
#define SIGNET_IOC_COPIAR	_IOWR('S', 16, struct signet_copiar)

/* B (con S): libera su copia (ya no la abre) y firma el recibo con K. */
struct signet_liberar {
	struct signet_blob k_pub, k_priv, d_pub, copia;
	struct signet_blob recibo;	/* salida */
};
#define SIGNET_IOC_LIBERAR	_IOWR('S', 17, struct signet_liberar)

/* La llave (con S): desempareja a B con los recibos de sus copias o, si se
 * perdió, sin ellos (como mucho 4 veces en total). */
struct signet_desemparejar {
	struct signet_blob d_pub_b, k_pub_b, recibos;
	__u32 sin_recibo;
	__u32 relleno;
};
#define SIGNET_IOC_DESEMPAREJAR	_IOW('S', 18, struct signet_desemparejar)

/*
 * La llave (con S): comprueba la llave de otro dueño (como COPIAR) y le vende
 * (tipo 1: su original deja de abrirse aquí; el otro recibe una licencia
 * original de 256 bytes) o le presta (tipo 2: el original se bloquea hasta que
 * vuelva; el otro recibe un préstamo de duracion_ms de uso, 288 bytes). Solo
 * si no hay copias de esa compra fuera. La licencia sale en c.copia.
 */
#define SIGNET_TAM_PRESTAMO	288
#define SIGNET_TAM_REGISTRO	312
struct signet_transferir {
	struct signet_copiar c;
	__u32 tipo;
	__u32 relleno2;
	__u64 duracion_ms;
	struct signet_blob k_pub, k_priv;	/* para firmar el registro */
	struct signet_blob registro;		/* salida: SIGNET_TAM_REGISTRO bytes */
};
#define SIGNET_IOC_TRANSFERIR	_IOWR('S', 19, struct signet_transferir)

/* La llave (con S): recoge copias, o un préstamo devuelto, con sus recibos. */
#define SIGNET_IOC_RECOGER	_IOW('S', 20, struct signet_desemparejar)

/*
 * PIN del dueño (SPEC 13.1). PONER_PIN: pone uno nuevo (si ya hay, hace falta
 * el viejo). DESBLOQUEAR: con el PIN bueno, este descriptor puede emparejar,
 * transferir o desemparejar sin recibo durante 60 s. Tres fallos seguidos
 * obligan a esperar 1, 2, 4… minutos (reloj del TPM).
 */
struct signet_pin {
	struct signet_blob pin, viejo;
};
#define SIGNET_IOC_PONER_PIN	_IOW('S', 21, struct signet_pin)
#define SIGNET_IOC_DESBLOQUEAR	_IOW('S', 22, struct signet_pin)
#define SIGNET_IOC_CONVERTIR	_IOWR('S', 7, struct signet_convertir)
#define SIGNET_IOC_REVOCAR	_IOW('S', 8, struct signet_revocar)

/*
 * Tras SIGNET_IOC_ABRIR, cada write() es una trama tal como va en el archivo:
 * nonce (12) || audio cifrado || etiqueta GCM (16), en orden.
 */

#endif
