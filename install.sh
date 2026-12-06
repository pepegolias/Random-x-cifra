#!/bin/sh
set -eu
prefix="${HOME}/.local"
if [ "$#" -gt 0 ]; then
    if [ "$#" -ne 2 ] || [ "$1" != "--prefix" ] || [ -z "$2" ]; then
        echo 'Uso: ./install.sh [--prefix /caminho]' >&2
        exit 1
    fi
    prefix=$2
fi
case "$prefix" in /*) ;; *) echo 'O prefixo deve ser um caminho absoluto.' >&2; exit 1 ;; esac
case "$(uname -s):$(uname -m)" in Linux:x86_64) ;; *) echo 'Este binario requer Linux x86-64.' >&2; exit 1 ;; esac
package_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if ! "$package_root/bin/randomx-cifra" --version >/dev/null; then
    echo 'Dependencias ausentes/incompativeis: use Linux x86-64 com glibc >=2.39, libcurl OpenSSL, libcrypto 3 e libstdc++.' >&2
    exit 1
fi
install -d "$prefix/bin" "$prefix/lib" "$prefix/include" "$prefix/share/doc/randomx-cifra/licenses"
install -m 0755 "$package_root/bin/randomx-cifra" "$prefix/bin/randomx-cifra"
install -m 0644 "$package_root/lib/librandomx.a" "$package_root/lib/librandomx-cifra.a" "$prefix/lib/"
install -m 0644 "$package_root/include/"* "$prefix/include/"
install -m 0644 "$package_root/README-CIFRA.md" "$package_root/protocol.md" "$package_root/VALIDACAO.md" "$package_root/SECURITY-MEMORY.md" "$package_root/equacoes-cifra-v0.16.md" "$package_root/CHANGELOG.md" "$prefix/share/doc/randomx-cifra/"
install -m 0644 "$package_root/licenses/"* "$prefix/share/doc/randomx-cifra/licenses/"
printf 'Instalado: %s/bin/randomx-cifra\n' "$prefix"
