M = ../modulo
CFLAGS = -O2 -g -Wall -Wextra -Wno-unused-parameter -I$(M)

prueba_nucleo: prueba_nucleo.c plat_usuario.c $(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c \
		$(M)/signet_tpm.h $(M)/signet_marca.h $(M)/signet_plat.h $(M)/signet_config.h \
		$(M)/signet_autoridad.h $(M)/signet_raices.h
	$(CC) $(CFLAGS) -o $@ prueba_nucleo.c plat_usuario.c $(M)/signet_tpm.c $(M)/signet_marca.c $(M)/signet_id.c -lcrypto

# Repetición del PCR 7 con un registro de eventos real (véase prueba_registro.c).
prueba_registro: prueba_registro.c $(M)/signet_registro.c $(M)/signet_registro.h
	$(CC) $(CFLAGS) -include string.h -o $@ prueba_registro.c $(M)/signet_registro.c -lcrypto

clean:
	rm -f prueba_nucleo prueba_registro

# La autoridad de prueba es la misma que usa la VM (n2/vm/claves).
AUTORIDAD ?= ../vm/claves/autoridad.pem
$(M)/signet_autoridad.h: $(AUTORIDAD) $(M)/generar_autoridad.py
	python3 $(M)/generar_autoridad.py $(AUTORIDAD) $@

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
