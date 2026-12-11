#!/usr/bin/env bash
set -euo pipefail
OQS_COMMIT=94b421ebb82405c843dba4e9aa521a56ee5a333d
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
DEPS=${DEPS:-"$ROOT/.deps"}
PREFIX=${OQS_ROOT:-"$DEPS/oqs-install"}
if [[ ! -d "$DEPS/liboqs/.git" ]]; then
  mkdir -p "$DEPS"
  git clone --filter=blob:none https://github.com/open-quantum-safe/liboqs.git "$DEPS/liboqs"
fi
git -C "$DEPS/liboqs" cat-file -e "$OQS_COMMIT^{commit}" 2>/dev/null || git -C "$DEPS/liboqs" fetch origin "$OQS_COMMIT"
actual=$(git -C "$DEPS/liboqs" rev-parse HEAD)
if [[ "$actual" != "$OQS_COMMIT" ]]; then
  git -C "$DEPS/liboqs" checkout --detach "$OQS_COMMIT"
fi
actual=$(git -C "$DEPS/liboqs" rev-parse HEAD)
[[ "$actual" == "$OQS_COMMIT" ]] || { echo "liboqs commit verification failed" >&2; exit 1; }
cmake -S "$DEPS/liboqs" -B "$DEPS/liboqs/build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF -DOQS_USE_OPENSSL=ON \
  -DOQS_MINIMAL_BUILD='KEM_ml_kem_768'
cmake --build "$DEPS/liboqs/build" -j2
cmake --install "$DEPS/liboqs/build"
cmake -S "$ROOT" -B "$ROOT/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DOQS_ROOT="$PREFIX"
cmake --build "$ROOT/build" -j2
ctest --test-dir "$ROOT/build" --output-on-failure -j1
