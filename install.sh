#!/bin/sh
set -eu
pkg=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
prefix=${HOME:-}/.local
case $# in
  0) [ -n "${HOME:-}" ] || { echo 'Informe --prefix quando HOME estiver ausente.' >&2; exit 2; };;
  2) [ "$1" = --prefix ] && [ -n "$2" ] || { echo 'Uso: ./install.sh [--prefix /caminho]' >&2; exit 2; }; prefix=$2;;
  *) echo 'Uso: ./install.sh [--prefix /caminho]' >&2; exit 2;;
esac
case "$prefix" in /*) ;; *) echo 'O prefixo deve ser absoluto.' >&2; exit 2;; esac
case "$(uname -s):$(uname -m)" in Linux:x86_64) ;; *) echo 'Requer Linux x86-64.' >&2; exit 1;; esac
(cd "$pkg" && sha256sum --quiet -c SHA256SUMS)
"$pkg/bin/randomx-cifra" --version >/dev/null ||
    { echo 'Binário incompatível; confira OpenSSL, glibc e a opção de recompilar.' >&2; exit 1; }
docs='README-GUI.md README-CIFRA.md README-WAV-28.md README-ACESSO.md README-GPU-29.md README-TPM-PCR-30.md README-SNP-CANAL.md README-ENERGIA-17.md protocol.md equacoes-cifra-v0.17.md equacoes-cifra-v0.18.md equacoes-cifra-v0.19.md EQUACOES-RECONCILIACAO.md EQUACOES-WAV-28.md TPM-COUNTER.md SECURITY-MEMORY.md VALIDACAO.md CHANGELOG.md'
phase=check
file() {
    mode=$1; from=$2; to=$3
    [ -f "$from" ] && [ -r "$from" ] || { echo "Arquivo ausente: $from" >&2; exit 1; }
    if [ -e "$to" ] || [ -L "$to" ]; then
        [ ! -L "$to" ] && [ -f "$to" ] && cmp -s -- "$from" "$to" ||
            { echo "Não sobrescrevi $to; escolha outro --prefix." >&2; exit 1; }
        [ "$mode" != 0755 ] || [ -x "$to" ] || { echo "Arquivo existente sem execução: $to" >&2; exit 1; }
        return
    fi
    [ "$phase" = install ] || return 0
    dir=$(dirname -- "$to")
    mkdir -p -- "$dir"
    tmp=$(mktemp -- "$dir/.rxc-install.XXXXXXXX")
    if ! (install -m "$mode" -- "$from" "$tmp" && ln -T -- "$tmp" "$to"); then
        rm -f -- "$tmp"
        exit 1
    fi
    rm -f -- "$tmp"
}
plan() {
    file 0755 "$pkg/bin/randomx-cifra" "$prefix/bin/randomx-cifra"
    for tool in randomx-cifra-gui randomx-cifra-access randomx-cifra-tpm randomx-cifra-snp; do
        file 0755 "$pkg/bin/$tool" "$prefix/bin/$tool"
    done
    if [ -f "$pkg/libexec/rxc-snp-channel" ]; then
        file 0755 "$pkg/libexec/rxc-snp-channel" "$prefix/libexec/rxc-snp-channel"
    fi
    file 0644 "$pkg/VARIANTE-GUI.txt" "$prefix/VARIANTE-GUI.txt"
    for f in librandomx.a librandomx-cifra.a; do file 0644 "$pkg/lib/$f" "$prefix/lib/$f"; done
    while IFS= read -r h; do
        n=$(basename -- "$h")
        file 0644 "$pkg/include/$n" "$prefix/include/$n"
    done < "$pkg/source/sdk-headers.txt"
    for f in $docs; do file 0644 "$pkg/$f" "$prefix/share/doc/randomx-cifra/$f"; done
    for f in LICENSE LICENSE-CIFRA; do file 0644 "$pkg/licenses/$f" "$prefix/share/doc/randomx-cifra/licenses/$f"; done
}
plan
phase=install
plan
printf 'Instalado: %s/bin/randomx-cifra\n' "$prefix"
