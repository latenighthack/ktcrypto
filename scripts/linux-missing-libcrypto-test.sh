#!/usr/bin/env bash
# Checks behaviour on a system with no libcrypto.so.3: KtCrypto.isAvailable() is false and every
# operation throws UnsupportedOperationException.
#
# Usage: scripts/linux-missing-libcrypto-test.sh [--arch x64|arm64]
#        scripts/linux-missing-libcrypto-test.sh --native [--arch x64|arm64]
#
# Uses a stock image and deletes any libcrypto.so.3 in the (throwaway) container before running.
#
# --native runs on this Linux host instead of in Docker (CI). Nothing is deleted: libcrypto is hidden by
# mounting /dev/null over it in a private mount namespace that only the test process sees. Needs root or
# passwordless sudo, and --arch must match the host.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
arch=x64
native=""
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) arch="$2"; shift 2 ;;
    --native) native=1; shift ;;
    *) sed -n '2,14p' "$0"; exit 2 ;;
  esac
done
case "$arch" in
  x64) platform=linux/amd64; target=linuxX64; machine=x86_64 ;;
  arm64) platform=linux/arm64; target=linuxArm64; machine=aarch64 ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
dir="$root/library/build/bin/$target/debugTest"
[ -f "$dir/test.kexe" ] || { echo "no test binary at $dir/test.kexe" >&2; exit 2; }
image="${LINUX_TEST_IMAGE:-ubuntu:24.04}"

# Runs once libcrypto is gone. $1: test binary.
run='
  set -e
  out=$(mktemp)
  KTC_EXPECT_NO_LIBCRYPTO=1 "$1" --ktest_filter="com.latenighthack.ktcrypto.LibCryptoTest.systemWithoutLibCrypto" | tee "$out"
  grep -q "missing-libcrypto: isAvailable() is false" "$out"
  rm -f "$out"
'

if [ -n "$native" ]; then
  [ "$(uname -s) $(uname -m)" = "Linux $machine" ] || { echo "--native --arch $arch needs a Linux $machine host" >&2; exit 2; }
  sudo=""
  [ "$(id -u)" = 0 ] || sudo=sudo
  echo "== missing-libcrypto test on this host (private mount namespace)"
  hide='
    set -e
    for lib in $(find /usr/lib /usr/lib64 /usr/local/lib -name "libcrypto.so*" -type f 2>/dev/null); do
      mount --bind /dev/null "$lib"
    done
    # -size makes find stat the path; the directory entry alone still says "regular file" under the mount.
    left=$(find /usr/lib /usr/lib64 /usr/local/lib -name "libcrypto.so*" -type f -size +0 2>/dev/null || true)
    [ -z "$left" ] || { echo "could not hide: $left" >&2; exit 1; }
  '
  exec $sudo unshare --mount --propagation private bash -c "$hide$run" bash "$dir/test.kexe"
fi

delete='
  set -e
  find /usr/lib /usr/lib64 -name "libcrypto.so*" -delete 2>/dev/null || true
  [ -z "$(find /usr/lib /usr/lib64 -name "libcrypto.so*" 2>/dev/null)" ]
'

echo "== missing-libcrypto test on $image ($platform)"
docker run --rm --platform "$platform" -v "$dir:/t:ro" "$image" bash -c "$delete$run" bash /t/test.kexe
