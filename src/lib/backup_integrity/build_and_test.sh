#!/usr/bin/env bash
# Reproducible build + acceptance run for the KeyBackupIntegrity component.
#
# Usage:
#   ./build_and_test.sh            # Release build, tests + OpenSSL scenarios
#   ./build_and_test.sh --bench    # additionally run the 1.2x perf check
#   KBI_BUILD_DIR=/tmp/kbi-build ./build_and_test.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="${KBI_BUILD_DIR:-/tmp/kbi-cmake-$$}"

cmake -S "$DIR" -B "$BUILD" \
    -DCMAKE_BUILD_TYPE=Release \
    -DKBI_BUILD_TESTS=ON \
    -DKBI_BUILD_CLI=ON \
    -DKBI_WITH_OPENSSL=ON
cmake --build "$BUILD" --parallel "$(nproc)"

"$BUILD/backup_integrity_tests"

if [[ "${1:-}" == "--bench" ]]; then
    "$BUILD/backup_integrity_tests" --bench-strict
fi

echo
echo "KeyBackupIntegrity build and tests OK (build dir: $BUILD)"
