#!/bin/bash
# Baja el stub de systemd (linuxx64.efi.stub) de varias distribuciones, de sus
# repositorios oficiales, para comparar_stub.py:  stubs.sh DIR
set -euo pipefail
D=$1; mkdir -p "$D"
obtener() {   # nombre  repositorio  distribución  componente
  local t; t=$(mktemp -d)
  local f; f=$(curl -fsSL "$2/dists/$3/$4/binary-amd64/Packages.xz" | xz -d |
    awk '/^Package: /{p=($2=="systemd-boot-efi")} p&&/^Filename: /&&!h{print $2; h=1}')
  [[ -n $f ]] || { echo "$1: no encuentro systemd-boot-efi" >&2; exit 1; }
  curl -fsSL "$2/$f" -o "$t/p.deb"
  dpkg-deb -x "$t/p.deb" "$t/x"
  cp "$t/x/usr/lib/systemd/boot/efi/linuxx64.efi.stub" "$D/$1.efi"
  echo "$1: $(basename "$f")"
  rm -rf "$t"
}
obtener ubuntu-24.04 http://archive.ubuntu.com/ubuntu noble universe
obtener debian-13 http://deb.debian.org/debian trixie main
obtener debian-sid http://deb.debian.org/debian sid main
cp /usr/lib/systemd/boot/efi/linuxx64.efi.stub "$D/ubuntu-local.efi"
echo "ubuntu-local: $(dpkg-query -W -f '${Version}' systemd-boot-efi)"
