#!/usr/bin/env bash
# Runs the whole Linux test suite in a process that already holds a second "OpenSSL".
#
# Usage: scripts/linux-two-openssl-test.sh [--arch x64|arm64] [--image IMAGE]
#
# The second OpenSSL is a shim built in the container from the function list in libcrypto.def: it exports
# the same names ktcrypto uses, and every one of them aborts. It is LD_PRELOADed, so it wins every lookup
# in the process's global scope. The suite can only pass if ktcrypto's calls all go to libcrypto.so.3
# (resolved through its own dlopen handle) and none of them is diverted to the shim.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
arch=x64
image="ubuntu:24.04"
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) arch="$2"; shift 2 ;;
    --image) image="$2"; shift 2 ;;
    *) sed -n '2,10p' "$0"; exit 2 ;;
  esac
done
case "$arch" in
  x64) platform=linux/amd64; target=linuxX64 ;;
  arm64) platform=linux/arm64; target=linuxArm64 ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
dir="$root/library/build/bin/$target/debugTest"
[ -f "$dir/test.kexe" ] || { echo "run ./gradlew :library:linkDebugTest${target/l/L} first" >&2; exit 2; }

echo "== two-OpenSSL test on $image ($platform)"
docker run --rm --platform "$platform" -v "$dir:/t:ro" \
  -v "$root/library/src/nativeInterop/cinterop/libcrypto.def:/libcrypto.def:ro" "$image" bash -c '
  set -e
  if command -v apt-get >/dev/null; then
    apt-get update -qq >/dev/null && apt-get install -y -qq openssl gcc libc6-dev >/dev/null 2>&1
  else
    if dnf list openssl3-libs >/dev/null 2>&1; then pkg=openssl3-libs; else pkg=openssl-libs; fi
    dnf install -y -q gcc "$pkg" libxcrypt-compat >/dev/null 2>&1
  fi
  names=$(sed -n "/^#define KTC_FUNCTIONS/,/^$/p" /libcrypto.def | sed -n "s/^ *F(\([A-Za-z0-9_]*\)).*/\1/p")
  { echo "#include <stdio.h>"; echo "#include <stdlib.h>"
    for n in $names; do
      echo "void $n(void) { fputs(\"other OpenSSL called: $n\\n\", stderr); abort(); }"
    done; } > /tmp/shim.c
  gcc -shared -fPIC -w -o /tmp/libktc_other_ssl.so /tmp/shim.c
  echo "arch: $(uname -m); shim exports $(echo "$names" | wc -l) functions"
  LD_PRELOAD=/tmp/libktc_other_ssl.so KTC_EXPECT_OTHER_OPENSSL=libktc_other_ssl.so /t/test.kexe
'
