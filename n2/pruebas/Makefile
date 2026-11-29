M = ../modulo
CFLAGS = -O2 -g -Wall -Wextra -Wno-unused-parameter -I$(M)

prueba_nucleo: prueba_nucleo.c plat_usuario.c $(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c \
		$(M)/signet_tpm.h $(M)/signet_marca.h $(M)/signet_plat.h $(M)/signet_config.h \
		$(M)/signet_autoridad.h
	$(CC) $(CFLAGS) -o $@ prueba_nucleo.c plat_usuario.c $(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c -lcrypto

clean:
	rm -f prueba_nucleo

# La autoridad de prueba es la misma que usa la VM (n2/vm/claves).
AUTORIDAD ?= ../vm/claves/autoridad.pem
$(M)/signet_autoridad.h: $(AUTORIDAD) $(M)/generar_autoridad.py
	python3 $(M)/generar_autoridad.py $(AUTORIDAD) $@

$(AUTORIDAD):
	mkdir -p $(dir $@)
	openssl genrsa -out $@ 2048 2>/dev/null
	chmod 600 $@
