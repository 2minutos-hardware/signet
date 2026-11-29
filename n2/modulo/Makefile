# signet.ko. Uso: make [KDIR=/ruta/al/kernel]
ifneq ($(KERNELRELEASE),)
obj-m := signet.o
signet-y := signet_mod.o signet_plat_kernel.o signet_tpm.o signet_marca.o signet_id.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build
# Clave de la autoridad que firma los estados de arranque (la distribución).
AUTORIDAD ?= $(CURDIR)/../vm/claves/autoridad.pem

all: signet_autoridad.h
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

signet_autoridad.h: $(AUTORIDAD) generar_autoridad.py
	python3 generar_autoridad.py $(AUTORIDAD) $@

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
endif
