# KtCrypto

KtCrypto is a Kotlin Multiplatform library of a few cryptographic primitives behind one `suspend` API:
SHA-256, HMAC-SHA256, HKDF-SHA256, secure random bytes, AES-GCM (with optional associated data), and ECDSA signatures and ECDH key agreement on P-256
(secp256r1). Each platform uses its own crypto backend, and keys, signatures and ciphertexts use the
same wire formats everywhere, so data produced on one platform can be read on any other. It is
published as `com.latenighthack.ktcrypto:ktcrypto-library`.

## Platforms

| Platform | Targets | Backend |
| --- | --- | --- |
| JVM | `jvm` | The JDK's JCA providers for SHA-256, random and AES-GCM; BouncyCastle for P-256 |
| Android (API 26+) | `android` | As on the JVM |
| JS (browser) | `js` | WebCrypto |
| iOS 16+ | `iosArm64`, `iosX64`, `iosSimulatorArm64` | A CryptoKit Swift shim for P-256 and AES-GCM; CommonCrypto for SHA-256; the Security framework for random |
| macOS 13+ | `macosArm64`, `macosX64` | The existing CryptoKit Swift shim and CommonCrypto, as on iOS |
| Linux | `linuxX64`, `linuxArm64` | The distribution's OpenSSL `libcrypto.so.3`, loaded with `dlopen` at runtime. Requires OpenSSL 3. Distribution security updates apply |
| Windows 10+ | `mingwX64` | CNG: `bcrypt.dll` for hashing, random, AES and P-256 (generate, sign, verify, ECDH); `ncrypt.dll` only to derive a public key from a private scalar |

## Wire formats

| Value | Encoding |
| --- | --- |
| ECDSA P-256 signature (SHA-256) | 64 bytes, raw `r ‖ s` (not DER) |
| P-256 public key | 33 bytes, SEC1 compressed |
| P-256 private key | 32 bytes, the raw big-endian scalar |
| AES-GCM ciphertext | `iv (12 bytes) ‖ ciphertext ‖ tag (16 bytes)` |

## Linux: OpenSSL 3

Linux needs OpenSSL 3, for example Ubuntu 22.04+, Debian 12+, RHEL 9+ or Fedora 36+.
`libcrypto.so.3` is loaded with `dlopen` at run time, so there is no link-time dependency on OpenSSL,
and the distribution's security updates apply without rebuilding your app.

Only `libcrypto.so.3` is loaded. Fedora 45 and later ship OpenSSL 4 by default. There, install the
`openssl3-libs` package. OpenSSL 4 (`libcrypto.so.4`) is not supported yet.

If the library cannot be loaded, `KtCrypto.isAvailable()` returns `false` and every operation throws
`UnsupportedOperationException`. On all other platforms it returns `true`. Probe it at startup:

```kotlin
import com.latenighthack.ktcrypto.KtCrypto

fun requireCrypto() {
    check(KtCrypto.isAvailable()) {
        "OpenSSL 3 (libcrypto.so.3) is required. Install it with your distribution's package manager."
    }
}
```

App packagers: Kotlin/Native Linux binaries also need `libcrypt.so.1` (on Fedora, the
`libxcrypt-compat` package).

## Platform notes

- **macOS:** the minimum is macOS 13, for CryptoKit's `compressedRepresentation`.
- **Windows:** Windows 10 or later is required (CNG algorithm pseudo-handles).
- **JS:** AES-192 is not supported (a WebCrypto limitation in browsers).

## License

Apache License 2.0. See [LICENSE](LICENSE).
