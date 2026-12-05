M = ../modulo
CFLAGS = -O2 -g -Wall -Wextra -Wno-unused-parameter -I$(M)

prueba_nucleo: prueba_nucleo.c plat_usuario.c $(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c \
		$(M)/signet_tpm.h $(M)/signet_marca.h $(M)/signet_plat.h $(M)/signet_config.h \
		$(M)/signet_autoridad.h $(M)/signet_raices.h $(M)/signet_tienda.h
	$(CC) $(CFLAGS) -o $@ prueba_nucleo.c plat_usuario.c $(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c -lcrypto

# Para un TPM de verdad: el PCR de fase es el 23 (se puede reiniciar), no el 11
# del sistema. Las raíces, las que se den (por ejemplo, la de Microsoft Pluton).
prueba_tpm_real: prueba_nucleo.c plat_usuario.c $(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c \
		$(M)/signet_tpm.h $(M)/signet_plat.h $(M)/signet_config.h $(M)/signet_autoridad.h \
		$(M)/signet_tienda.h raices_tpm_real.h
	$(CC) $(CFLAGS) -DSIGNET_PCR_FASE=23 -DSIGNET_RAICES_ARCHIVO='"raices_tpm_real.h"' -I. -o $@ prueba_nucleo.c plat_usuario.c \
		$(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c -lcrypto

RAICES_REAL ?= ../raices_tpm/*.pem
raices_tpm_real.h: $(wildcard $(RAICES_REAL)) $(M)/generar_raices.py
	python3 $(M)/generar_raices.py $@ $(RAICES_REAL)

# Repetición del PCR 7 con un registro de eventos real (véase prueba_registro.c).
prueba_registro: prueba_registro.c $(M)/signet_registro.c $(M)/signet_registro.h
	$(CC) $(CFLAGS) -include string.h -o $@ prueba_registro.c $(M)/signet_registro.c -lcrypto

clean:
	rm -f prueba_nucleo prueba_registro prueba_tpm_real prueba_flac prueba_marca prueba_sbc raices_tpm_real.h

# La autoridad de prueba es la misma que usa la VM (n2/vm/claves).
AUTORIDAD ?= ../vm/claves/autoridad.pem
$(M)/signet_autoridad.h: $(AUTORIDAD) $(M)/generar_autoridad.py
	python3 $(M)/generar_autoridad.py $(AUTORIDAD) $@

# La tienda de prueba que firma las listas de revocaciones (la misma que la VM).
TIENDA ?= ../vm/claves/tienda.pem
$(M)/signet_tienda.h: $(TIENDA) $(M)/generar_autoridad.py
	python3 $(M)/generar_autoridad.py --tienda $(TIENDA) $@

$(TIENDA):
	mkdir -p $(dir $@)
	openssl genrsa -out $@ 2048 2>/dev/null
	chmod 600 $@

$(AUTORIDAD):
	mkdir -p $(dir $@)
	openssl genrsa -out $@ 2048 2>/dev/null
	chmod 600 $@

# Las raíces de TPM de prueba son las del fabricante de n2/fabricar_tpm.sh.
RAICES ?= ../vm/claves/fabricante_tpm/raiz.pem
$(M)/signet_raices.h: $(RAICES) $(M)/generar_raices.py
	python3 $(M)/generar_raices.py $@ $(RAICES)

../vm/claves/fabricante_tpm/raiz.pem:
	../fabricar_tpm.sh --ca

# El decodificador FLAC del módulo, en espacio de usuario (véase prueba_flac.py).
prueba_flac: prueba_flac.c $(M)/signet_flac.c $(M)/signet_flac.h $(M)/signet_plat.h
	$(CC) $(CFLAGS) -fsanitize=address,undefined -o $@ prueba_flac.c $(M)/signet_flac.c

# La marca del módulo, en espacio de usuario (véase prueba_marca.py).
prueba_marca: prueba_marca.c $(M)/signet_marca.c $(M)/signet_marca.h $(M)/signet_seno.h $(M)/signet_plat.h
	$(CC) $(CFLAGS) -fsanitize=address,undefined -o $@ prueba_marca.c $(M)/signet_marca.c -lcrypto

# El codificador SBC del módulo, en espacio de usuario (véase prueba_sbc.py).
prueba_sbc: prueba_sbc.c $(M)/signet_sbc.c $(M)/signet_sbc.h $(M)/signet_sbc_tablas.h $(M)/signet_plat.h
	$(CC) $(CFLAGS) -fsanitize=address,undefined -o $@ prueba_sbc.c $(M)/signet_sbc.c
