#!/usr/bin/env bash
# «Fabrica» un swtpm como lo haría un fabricante de TPM: estado nuevo, EK
# estándar ECC P-256 (plantilla L-2 del TCG) con su certificado en NV
# 0x01C0000A y el certificado intermedio del fabricante en 0x01C00100, como
# en un TPM real (Pluton, por ejemplo, guarda así su cadena).
#
#   n2/fabricar_tpm.sh DIRECTORIO_DE_ESTADO_DE_SWTPM
#   n2/fabricar_tpm.sh --ca        (solo crea la CA, si no existe)
#
# La CA del fabricante de pruebas (raíz e intermedio) se crea la primera vez
# en n2/vm/claves/fabricante_tpm/. signet.ko solo confía en los EK cuya cadena
# llega a una raíz compilada en él (signet_raices.h, que se genera a partir de
# raiz.pem). Si el directorio ya está fabricado, no hace nada.
set -euo pipefail
N2="$(cd "$(dirname "$0")" && pwd)"
ESTADO="$1"
# SIGNET_FABRICANTE: otra CA (para probar un TPM de un fabricante desconocido).
CA="${SIGNET_FABRICANTE:-$N2/vm/claves/fabricante_tpm}"
P=2371
NV_EK=0x01C0000A
NV_CADENA=0x01C00100

[[ "$ESTADO" != --ca && -f "$ESTADO/.fabricado" ]] && exit 0
mkdir -p "$CA"

# -- La CA del fabricante: raíz ECDSA P-384 y un intermedio P-256 que firma EK.
if [[ ! -f "$CA/intermedio.pem" ]]; then
  (
    cd "$CA"
    openssl ecparam -name secp384r1 -genkey -noout -out raiz.key 2>/dev/null
    openssl req -x509 -new -key raiz.key -sha384 -days 7300 \
      -subj "/O=Signet pruebas/CN=Fabricante de TPM de pruebas (raiz)" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "subjectKeyIdentifier=hash" -out raiz.pem
    openssl ecparam -name prime256v1 -genkey -noout -out intermedio.key 2>/dev/null
    openssl req -new -key intermedio.key -out intermedio.csr \
      -subj "/O=Signet pruebas/CN=Fabricante de TPM de pruebas (EK ICA)"
    printf '%s\n' "basicConstraints=critical,CA:TRUE,pathlen:0" \
      "keyUsage=critical,keyCertSign,cRLSign" "subjectKeyIdentifier=hash" \
      "authorityKeyIdentifier=keyid" > intermedio.ext
    openssl x509 -req -in intermedio.csr -CA raiz.pem -CAkey raiz.key -sha384 \
      -days 3650 -extfile intermedio.ext -out intermedio.pem 2>/dev/null
    openssl x509 -in intermedio.pem -outform der -out intermedio.der
    chmod 600 raiz.key intermedio.key
    echo 1 > serie
  )
fi
[[ "$ESTADO" == --ca ]] && exit 0
mkdir -p "$ESTADO"
cat > "$CA/localca.conf" <<EOF
statedir = $CA
signingkey = $CA/intermedio.key
issuercert = $CA/intermedio.pem
certserial = $CA/serie
EOF
printf '%s\n' "--platform-manufacturer Signet" "--platform-version 1" \
  "--platform-model QEMU" > "$CA/localca.options"
cat > "$CA/swtpm_setup.conf" <<EOF
create_certs_tool = /usr/bin/swtpm_localca
create_certs_tool_config = $CA/localca.conf
create_certs_tool_options = $CA/localca.options
active_pcr_banks = sha256
EOF

# -- Estado nuevo con las EK que crea swtpm_setup (RSA y P-384).
rm -rf "$ESTADO"/*
swtpm_setup --tpm2 --tpmstate "$ESTADO" --create-ek-cert --pcr-banks sha256 \
  --config "$CA/swtpm_setup.conf" >/dev/null

# -- La EK P-256 estándar, su certificado y la cadena, escritos en NV con la
#    jerarquía de plataforma (la del fabricante; el firmware la cierra luego).
T="$(mktemp -d)"
trap 'swtpm_ioctl --tcp 127.0.0.1:$((P + 1)) -s 2>/dev/null || true; rm -rf "$T"' EXIT
swtpm socket --tpmstate dir="$ESTADO" --tpm2 --server type=tcp,port=$P \
  --ctrl type=tcp,port=$((P + 1)) --flags not-need-init,startup-clear --daemon
sleep 0.3
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$P"
tpm2_createek -G ecc -c "$T/ek.ctx" -u "$T/ek.pub" >/dev/null
tpm2_readpublic -c "$T/ek.ctx" -f pem -o "$T/ek.pem" >/dev/null
XY="$(openssl ec -pubin -in "$T/ek.pem" -outform der 2>/dev/null | tail -c 64 | od -An -tx1 -v | tr -d ' \n')"
swtpm_localca --type ek --ek "x=${XY:0:64},y=${XY:64:64},id=secp256r1" --dir "$T" \
  --tpm-spec-family 2.0 --tpm-spec-level 0 --tpm-spec-revision 183 \
  --tpm-manufacturer id:00001014 --tpm-model swtpm --tpm-version id:20240125 \
  --tpm2 --configfile "$CA/localca.conf" --optsfile "$CA/localca.options" >/dev/null
EK_CERT="$T/ek.cert"
escribir_nv() {   # índice, archivo
  tpm2_nvdefine "$1" -C p -s "$(stat -c %s "$2")" \
    -a "ppwrite|ppread|ownerread|authread|no_da|platformcreate" >/dev/null
  tpm2_nvwrite "$1" -C p -i "$2"
}
escribir_nv $NV_EK "$EK_CERT"
escribir_nv $NV_CADENA "$CA/intermedio.der"
tpm2_flushcontext "$T/ek.ctx" 2>/dev/null || true
touch "$ESTADO/.fabricado"
echo "  TPM fabricado: EK P-256 certificado en $NV_EK, intermedio en $NV_CADENA"
