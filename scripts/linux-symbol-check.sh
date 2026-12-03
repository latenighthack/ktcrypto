#!/usr/bin/env bash
# Checks that a Kotlin/Native shared library containing ktcrypto neither exports (nor imports) OpenSSL
# symbols nor depends on libcrypto.
#
# Usage: scripts/linux-symbol-check.sh              (needs Docker)
#        scripts/linux-symbol-check.sh --native     (on a Linux x64 host)
#
# Builds the test-only linuxX64 and linuxArm64 shared libraries, then runs nm and readelf in a container,
# or with --native on this host, which needs binutils and binutils-multiarch (CI).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
native=""
case "${1:-}" in
  "") ;;
  --native) native=1; [ "$(uname -s)" = Linux ] || { echo "--native needs a Linux host" >&2; exit 2; } ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
"$root/gradlew" -p "$root" -PktcryptoSymbolCheck --console=plain -q \
  :library:linkKtcryptoProbeDebugSharedLinuxX64 :library:linkKtcryptoProbeDebugSharedLinuxArm64

# $1: library/build/bin
check='
  set -e
  status=0
  pattern=" (EVP_|OSSL_|EC_|OpenSSL_|OPENSSL_|BN_|RAND_|ERR_)"
  for target in linuxX64 linuxArm64; do
    so=$(ls "$1"/$target/ktcryptoProbeDebugShared/*.so)
    echo "== $so"
    defined=$(nm -D --defined-only "$so")
    # Guard against a vacuous pass: ktcrypto itself must be in the library.
    grep -q "ktcrypto" <(strings "$so") || { echo "ktcrypto not present"; status=1; }
    echo "defined dynamic symbols: $(echo "$defined" | wc -l)"
    echo "OpenSSL symbols defined:   $(echo "$defined" | grep -cE "$pattern" || true)"
    echo "OpenSSL symbols undefined: $(nm -D --undefined-only "$so" | grep -cE "$pattern" || true)"
    echo "DT_NEEDED: $(readelf -d "$so" | sed -n "s/.*(NEEDED).*\[\(.*\)\]/\1/p" | tr "\n" " ")"
    if nm -D "$so" | grep -E "$pattern"; then status=1; fi
    if readelf -d "$so" | grep NEEDED | grep -E "libcrypto|libssl"; then status=1; fi
  done
  [ $status = 0 ] && echo "symbol check passed" || echo "symbol check FAILED"
  exit $status
'

if [ -n "$native" ]; then
  exec bash -c "$check" bash "$root/library/build/bin"
fi
docker run --rm -v "$root/library/build/bin:/bin-in:ro" ubuntu:24.04 bash -c '
  set -e
  apt-get update -qq >/dev/null && apt-get install -y -qq binutils-multiarch binutils >/dev/null 2>&1
  exec bash -c "$0" bash /bin-in
' "$check"
