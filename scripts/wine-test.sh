#!/usr/bin/env bash
# Runs a Kotlin/Native mingwX64 test executable under Wine, in Docker (linux/amd64).
#
# Usage: ./gradlew :library:linkDebugTestMingwX64 && scripts/wine-test.sh [test.exe [test args...]]
#
# The default executable is library/build/bin/mingwX64/debugTest/test.exe. The image (WINE_TEST_IMAGE,
# default deltalist-wine-test: debian:stable-slim + wine) is built on first use. On a Linux host with
# Wine and no Docker, set WINE_TEST_NATIVE=1. The exit code is the executable's.
#
# Wine reimplements CNG (bcrypt/ncrypt) on top of GnuTLS and is not Windows: a pass here is not proof of
# Windows behaviour, and a failure may be a gap in Wine. Run the tests on real Windows to decide.
set -euo pipefail
image="${WINE_TEST_IMAGE:-deltalist-wine-test}"
exe="${1:-$(dirname "$0")/../library/build/bin/mingwX64/debugTest/test.exe}"
[ $# -ge 1 ] && shift
exe="$(cd "$(dirname "$exe")" && pwd)/$(basename "$exe")"

if [ -n "${WINE_TEST_NATIVE:-}" ]; then
  WINEDEBUG=-all exec wine "$exe" "$@"
fi
if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker build --platform linux/amd64 -t "$image" - <<'DOCKERFILE'
FROM debian:stable-slim
ENV DEBIAN_FRONTEND=noninteractive WINEDEBUG=-all WINEPREFIX=/wine
RUN dpkg --add-architecture i386 \
 && apt-get update \
 && apt-get install -y --no-install-recommends wine wine64 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE
fi
exec docker run --rm --platform linux/amd64 -e WINEDEBUG=-all -v "$(dirname "$exe"):/t:ro" "$image" \
  sh -c 'name="$1"; shift; w=$(command -v wine64 || command -v wine); exec "$w" "/t/$name" "$@"' sh "$(basename "$exe")" "$@"
