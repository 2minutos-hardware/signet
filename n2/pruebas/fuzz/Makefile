# Arneses de libFuzzer para el código de signet.ko que analiza entrada no
# fiable. Con clang:  make && ./fuzz_uki -max_total_time=60 semillas/uki
M = ../../modulo
CC = clang
CFLAGS = -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
	 -I$(M) -I. -Wall
TODOS = fuzz_flac fuzz_uki fuzz_registros fuzz_tpm

all: $(TODOS)

fuzz_flac: fuzz_flac.c $(M)/signet_flac.c
	$(CC) $(CFLAGS) -o $@ $^
fuzz_uki: fuzz_uki.c plat_fuzz.c $(M)/signet_uki.c
	$(CC) $(CFLAGS) -o $@ $^ -lcrypto
fuzz_registros: fuzz_registros.c plat_fuzz.c $(M)/signet_tpm.c $(M)/signet_registro.c $(M)/signet_id.c
	$(CC) $(CFLAGS) -o $@ $^ -lcrypto
fuzz_tpm: fuzz_tpm.c plat_fuzz.c $(M)/signet_tpm.c $(M)/signet_id.c
	$(CC) $(CFLAGS) -o $@ $^ -lcrypto

clean:
	rm -f $(TODOS)
