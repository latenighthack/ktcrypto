#!/usr/bin/env bash
# Checks behaviour on a system with no libcrypto.so.3: KtCrypto.isAvailable() is false and every
# operation throws UnsupportedOperationException.
#
# Usage: scripts/linux-missing-libcrypto-test.sh [--arch x64|arm64]
#
# Uses a stock image and deletes any libcrypto.so.3 in the (throwaway) container before running.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
arch=x64
if [ "${1:-}" = "--arch" ]; then arch="$2"; fi
case "$arch" in
  x64) platform=linux/amd64; target=linuxX64 ;;
  arm64) platform=linux/arm64; target=linuxArm64 ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
dir="$root/library/build/bin/$target/debugTest"
image="${LINUX_TEST_IMAGE:-ubuntu:24.04}"

echo "== missing-libcrypto test on $image ($platform)"
docker run --rm --platform "$platform" -v "$dir:/t:ro" "$image" bash -c '
  set -e
  find /usr/lib /usr/lib64 -name "libcrypto.so*" -delete 2>/dev/null || true
  [ -z "$(find /usr/lib /usr/lib64 -name "libcrypto.so*" 2>/dev/null)" ]
  KTC_EXPECT_NO_LIBCRYPTO=1 /t/test.kexe --ktest_filter="com.latenighthack.ktcrypto.LibCryptoTest.systemWithoutLibCrypto" | tee /tmp/out
  grep -q "missing-libcrypto: isAvailable() is false" /tmp/out
'
