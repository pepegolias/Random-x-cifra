#!/bin/sh
# Assemble existing build outputs. This command neither installs nor publishes.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case $# in 0|1|2) ;; *) echo 'Uso: ./package-local.sh [build-dir] [release-dir]' >&2; exit 2;; esac
build=${1:-"$src/build-cifra"}
release=${2:-"$src/../release/RandomX-Cifra-RXCIFR19-v0.19-linux-x86_64-sem-R3"}
[ ! -e "$release" ] && [ ! -L "$release" ] || { echo "Destino já existe: $release" >&2; exit 1; }
for f in randomx-cifra librandomx.a librandomx-cifra.a; do
    [ -f "$build/$f" ] || { echo "Artefato ausente: $build/$f; rode make -f Makefile.cifra all." >&2; exit 1; }
done
docs='README-GUI.md README-CIFRA.md README-WAV-28.md README-ACESSO.md README-GPU-29.md README-TPM-PCR-30.md README-SNP-CANAL.md README-ENERGIA-17.md protocol.md equacoes-cifra-v0.17.md equacoes-cifra-v0.18.md equacoes-cifra-v0.19.md EQUACOES-RECONCILIACAO.md EQUACOES-WAV-28.md TPM-COUNTER.md SECURITY-MEMORY.md VALIDACAO.md CHANGELOG.md'
for f in $docs install.sh LICENSE LICENSE-CIFRA sdk-headers.txt; do test -f "$src/$f"; done
while IFS= read -r h; do test -f "$src/$h"; done < "$src/sdk-headers.txt"
mkdir -p -- "$(dirname -- "$release")"
stage=$(mktemp -d -- "$(dirname -- "$release")/.rxc-package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$stage/bin" "$stage/lib" "$stage/include" "$stage/licenses" "$stage/source"
install -m 0755 "$build/randomx-cifra" "$stage/bin/"
for tool in randomx-cifra-gui randomx-cifra-access randomx-cifra-tpm randomx-cifra-snp; do
    install -m 0755 "$src/tools/$tool" "$stage/bin/$tool"
done
if [ -f "$build/rxc-snp-channel" ]; then
    mkdir -p "$stage/libexec"
    install -m 0755 "$build/rxc-snp-channel" "$stage/libexec/rxc-snp-channel"
fi
printf '%s\n' "SEM R3 · BASE RECONCILIADA" > "$stage/VARIANTE-GUI.txt"
install -m 0644 "$build/librandomx.a" "$build/librandomx-cifra.a" "$stage/lib/"
while IFS= read -r h; do install -m 0644 "$src/$h" "$stage/include/"; done < "$src/sdk-headers.txt"
install -m 0644 "$src/LICENSE" "$src/LICENSE-CIFRA" "$stage/licenses/"
for f in $docs; do install -m 0644 "$src/$f" "$stage/"; done
install -m 0755 "$src/install.sh" "$stage/"
# Explicit allowlist: do not silently include local keys, logs, Git or build outputs.
(cd "$src" && {
    printf '%s\0' Makefile.cifra CMakeLists.txt sdk-headers.txt LICENSE LICENSE-CIFRA install.sh package-local.sh tools/randomx-cifra-gui tools/randomx-cifra-access tools/randomx-cifra-tpm tools/randomx-cifra-snp
    for f in $docs; do printf '%s\0' "$f"; done
    for dir in cifra src tests tools doc; do
        [ -d "$dir" ] || continue
        find "$dir" -type f \( -name '*.c' -o -name '*.cpp' -o -name '*.h' -o -name '*.hpp' -o -name '*.S' -o -name '*.s' -o -name '*.asm' -o -name '*.py' -o -name '*.md' -o -name '*.txt' \) ! -path '*/.*' -print0
    done
} | tar --null -T - -cf "$stage/source.tar")
tar -xf "$stage/source.tar" -C "$stage/source"
rm -- "$stage/source.tar"
(cd "$stage" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)
mv -T -n -- "$stage" "$release"
[ ! -e "$stage" ] || { echo "Não publiquei o pacote: o destino passou a existir." >&2; exit 1; }
printf 'Pacote preparado: %s\n' "$release"
