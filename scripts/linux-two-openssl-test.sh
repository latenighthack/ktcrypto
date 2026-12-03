#!/usr/bin/env bash
# Runs the whole Linux test suite in a process that already holds a second "OpenSSL".
#
# Usage: scripts/linux-two-openssl-test.sh [--arch x64|arm64] [--image IMAGE]
#        scripts/linux-two-openssl-test.sh --native [--arch x64|arm64]
#
# --native runs on this Linux host instead of in Docker (CI). The host needs gcc and libcrypto.so.3, and
# --arch must match it. The shim is built with the system gcc, not the Kotlin/Native toolchain.
#
# The second OpenSSL is a shim built in the container from the function list in libcrypto.def: it exports
# the same names ktcrypto uses, and every one of them aborts. It is LD_PRELOADed, so it wins every lookup
# in the process's global scope. The suite can only pass if ktcrypto's calls all go to libcrypto.so.3
# (resolved through its own dlopen handle) and none of them is diverted to the shim.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
arch=x64
image="ubuntu:24.04"
native=""
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) arch="$2"; shift 2 ;;
    --image) image="$2"; shift 2 ;;
    --native) native=1; shift ;;
    *) sed -n '2,15p' "$0"; exit 2 ;;
  esac
done
case "$arch" in
  x64) platform=linux/amd64; target=linuxX64; machine=x86_64 ;;
  arm64) platform=linux/arm64; target=linuxArm64; machine=aarch64 ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
dir="$root/library/build/bin/$target/debugTest"
[ -f "$dir/test.kexe" ] || { echo "run ./gradlew :library:linkDebugTest${target/l/L} first" >&2; exit 2; }

# Runs inside the container, or on the host with --native. $1: libcrypto.def, $2: test binary.
run='
  set -e
  work=$(mktemp -d)
  trap "rm -rf \"$work\"" EXIT
  names=$(sed -n "/^#define KTC_FUNCTIONS/,/^$/p" "$1" | sed -n "s/^ *F(\([A-Za-z0-9_]*\)).*/\1/p")
  { echo "#include <stdio.h>"; echo "#include <stdlib.h>"
    for n in $names; do
      echo "void $n(void) { fputs(\"other OpenSSL called: $n\\n\", stderr); abort(); }"
    done; } > "$work/shim.c"
  gcc -shared -fPIC -w -o "$work/libktc_other_ssl.so" "$work/shim.c"
  echo "arch: $(uname -m); shim exports $(echo "$names" | wc -l) functions"
  LD_PRELOAD="$work/libktc_other_ssl.so" KTC_EXPECT_OTHER_OPENSSL=libktc_other_ssl.so "$2"
'

if [ -n "$native" ]; then
  [ "$(uname -s) $(uname -m)" = "Linux $machine" ] || { echo "--native --arch $arch needs a Linux $machine host" >&2; exit 2; }
  echo "== two-OpenSSL test on this host"
  exec bash -c "$run" bash "$root/library/src/nativeInterop/cinterop/libcrypto.def" "$dir/test.kexe"
fi

install='
  set -e
  if command -v apt-get >/dev/null; then
    apt-get update -qq >/dev/null && apt-get install -y -qq openssl gcc libc6-dev >/dev/null 2>&1
  else
    if dnf list openssl3-libs >/dev/null 2>&1; then pkg=openssl3-libs; else pkg=openssl-libs; fi
    dnf install -y -q gcc "$pkg" libxcrypt-compat >/dev/null 2>&1
  fi
'

echo "== two-OpenSSL test on $image ($platform)"
docker run --rm --platform "$platform" -v "$dir:/t:ro" \
  -v "$root/library/src/nativeInterop/cinterop/libcrypto.def:/libcrypto.def:ro" "$image" \
  bash -c "$install$run" bash /libcrypto.def /t/test.kexe
