#!/bin/sh
# Assemble already-built local artifacts. No network or repository publication.
set -eu
package_source=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
package_build=${1:-"$package_source/build-v11"}
package_release=${2:-"$package_source/../release/RandomX-Cifra-12.0.0-candidate-linux-x86_64"}
mkdir -p "$package_release/bin" "$package_release/lib" "$package_release/include" "$package_release/licenses" "$package_release/tests" "$package_release/source"
install -m 0755 "$package_build/randomx-cifra" "$package_release/bin/"
install -m 0644 "$package_build/librandomx.a" "$package_build/librandomx-cifra.a" "$package_release/lib/"
install -m 0644 "$package_source/src/randomx.h" "$package_source/src/wide_state.hpp" "$package_source/cifra/cifra.hpp" "$package_source/cifra/security.hpp" "$package_source/src/secure_memory.h" "$package_source/src/secure_memory.hpp" "$package_source/src/split_memory.hpp" "$package_source/src/split_crypto.hpp" "$package_release/include/"
install -m 0644 "$package_source/LICENSE" "$package_source/LICENSE-CIFRA" "$package_release/licenses/"
install -m 0644 "$package_source/README-CIFRA.md" "$package_source/protocol.md" "$package_source/equacoes-cifra-v0.13.md" "$package_source/SECURITY-MEMORY.md" "$package_source/VALIDACAO.md" "$package_source/CHANGELOG.md" "$package_source/Dockerfile" "$package_release/"
install -m 0755 "$package_source/install.sh" "$package_release/"
for name in security-v11 pool-v11 pepper-input; do
    install -m 0644 "$package_build/$name.log" "$package_release/tests/"
done
install -m 0644 "$package_build/build-final.log" "$package_release/tests/"
tar -C "$package_source" --exclude='./build*' --exclude='./.git*' --exclude='*/__pycache__' --exclude='./cc*.s' --exclude='./cmake*.log' --exclude='./equacoes-cifra-v0.11.md' -cf - . | tar -C "$package_release/source" -xf -
printf 'Pacote preparado: %s\n' "$package_release"
