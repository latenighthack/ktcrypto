#!/usr/bin/env bash
# Runs ktcrypto's Linux test binary in a Linux container that has libcrypto.so.3.
#
# Usage: scripts/linux-test.sh [--arch x64|arm64] [--image IMAGE] [path/to/test.kexe]
#   ./gradlew :library:linkDebugTestLinuxX64 :library:linkDebugTestLinuxArm64
#   scripts/linux-test.sh --arch x64
#   scripts/linux-test.sh --arch arm64 --image fedora:latest
#
# Needs Docker. Default image: ubuntu:24.04 (override with --image or LINUX_TEST_IMAGE). The openssl
# package is installed first if the image has no libcrypto.so.3. On a Linux host,
# ./gradlew :library:linuxX64Test runs the x64 tests without Docker.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
arch=x64
image="${LINUX_TEST_IMAGE:-ubuntu:24.04}"
exe=""
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) arch="$2"; shift 2 ;;
    --image) image="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) exe="$1"; shift ;;
  esac
done
case "$arch" in
  x64) platform=linux/amd64; target=linuxX64 ;;
  arm64) platform=linux/arm64; target=linuxArm64 ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
exe="${exe:-$root/library/build/bin/$target/debugTest/test.kexe}"
[ -f "$exe" ] || { echo "no test binary at $exe" >&2; exit 2; }
exe="$(cd "$(dirname "$exe")" && pwd)/$(basename "$exe")"

echo "== $exe on $image ($platform)"
docker run --rm --platform "$platform" -v "$(dirname "$exe"):/t:ro" "$image" bash -c '
  set -e
  find_libcrypto() { find /usr/lib /usr/lib64 -name "libcrypto.so.3" 2>/dev/null | head -1; }
  if command -v apt-get >/dev/null; then
    [ -n "$(find_libcrypto)" ] || { apt-get update -qq >/dev/null && apt-get install -y -qq openssl >/dev/null 2>&1; }
  else
    # Kotlin/Native executables need libcrypt.so.1, which Fedora ships in libxcrypt-compat.
    # Fedora 45+ ships OpenSSL 4 (libcrypto.so.4) by default; libcrypto.so.3 is in openssl3-libs.
    if dnf list openssl3-libs >/dev/null 2>&1; then pkg=openssl3-libs; else pkg=openssl-libs; fi
    dnf install -y -q "$pkg" libxcrypt-compat >/dev/null 2>&1
  fi
  echo "arch: $(uname -m); libcrypto: $(find_libcrypto)"
  exec "/t/$0"
' "$(basename "$exe")"
