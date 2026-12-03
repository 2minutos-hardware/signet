# signet.ko. Uso: make [KDIR=/ruta/al/kernel]
ifneq ($(KERNELRELEASE),)
obj-m := signet.o
signet-y := signet_mod.o signet_plat_kernel.o signet_tpm.o signet_marca.o signet_id.o signet_registro.o signet_uki.o signet_flac.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
# Clave de la autoridad que firma los estados de arranque (la distribución).
AUTORIDAD ?= $(CURDIR)/../vm/claves/autoridad.pem
# Raíces de los fabricantes de TPM de confianza (por defecto, el de pruebas).
RAICES ?= $(CURDIR)/../vm/claves/fabricante_tpm/raiz.pem

# Certificado de la fundación, que firma las UKI que el módulo se autoaprueba.
FUNDACION ?= $(CURDIR)/../vm/claves/fundacion.pem

all: signet_autoridad.h signet_raices.h signet_fundacion.h
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

signet_autoridad.h: $(AUTORIDAD) generar_autoridad.py
	python3 generar_autoridad.py $(AUTORIDAD) $@

signet_fundacion.h: $(FUNDACION) generar_raices.py
	python3 generar_raices.py --nombre signet_fundacion $@ $(FUNDACION)

signet_raices.h: $(RAICES) generar_raices.py
	python3 generar_raices.py $@ $(RAICES)

$(CURDIR)/../vm/claves/fabricante_tpm/raiz.pem:
	../fabricar_tpm.sh --ca

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
endif
