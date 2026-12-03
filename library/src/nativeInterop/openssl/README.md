# Vendored OpenSSL 3 headers

Public headers used only to generate the Linux cinterop bindings. Nothing links against OpenSSL;
`libcrypto.so.3` is loaded at run time (see `../cinterop/libcrypto.def`).

- Source: Ubuntu 24.04 `libssl-dev` 3.0.13-0ubuntu3.18 (OpenSSL 3.0.13), the closure of the headers
  included by `libcrypto.def`. The generated `configuration.h` / `opensslconf.h` are the 64-bit
  Linux ones and are used for both linuxX64 and linuxArm64.
- License: Apache License 2.0 (`LICENSE.txt`).

Keep these at a 3.0 baseline so the code cannot start depending on a newer 3.x API by accident.
