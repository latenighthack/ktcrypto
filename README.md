# KtCrypto

KtCrypto is a Kotlin Multiplatform library of a few cryptographic primitives behind one `suspend` API:
SHA-256, HMAC-SHA256, HKDF-SHA256, secure random bytes, AES-GCM (with optional associated data), ECDSA signatures and ECDH key agreement on P-256
(secp256r1), and the X-Wing hybrid post-quantum KEM with single-shot HPKE (where a backend exists; see below). Each platform uses its own crypto backend, and keys, signatures and ciphertexts use the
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
| X-Wing private key | 32 bytes, the seed (draft `sk`) |
| X-Wing public key | 1216 bytes, `ML-KEM-768 encapsulation key (1184) ‖ X25519 public key (32)` |
| X-Wing ciphertext / HPKE `enc` | 1120 bytes, `ML-KEM-768 ciphertext (1088) ‖ X25519 ephemeral key (32)` |
| HPKE ciphertext | AES-256-GCM `ciphertext ‖ tag (16 bytes)`; the nonce is derived, not sent |

## X-Wing and HPKE

`XWing` implements [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/)
(ML-KEM-768 + X25519, SHA3-256 combiner). `Hpke.XWingSha256Aes256Gcm` is RFC 9180 HPKE base mode with
KEM X-Wing (`0x647a`), KDF HKDF-SHA256 and AEAD AES-256-GCM, one message per encapsulation. Both match
Go 1.26's `crypto/hpke` (`MLKEM768X25519()`, `HKDFSHA256()`, `AES256GCM()`) byte for byte: Go-sealed
messages open on every platform and every platform's messages open in Go.

```kotlin
val recipient = XWing.generateKeyPair()                  // or XWing.keyPairFromSeed(seed32)
val sealed = Hpke.XWingSha256Aes256Gcm.seal(recipient.publicKey, info, aad, plaintext)
// send sealed.enc (1120 bytes) and sealed.ciphertext
val opened = Hpke.XWingSha256Aes256Gcm.open(recipient.privateKey, sealed.enc, info, aad, sealed.ciphertext)
```

`open` throws `HpkeOpenException` for every failure (wrong key, tampered `enc` or ciphertext, different
`info` or `aad`, malformed sizes) and never returns partial plaintext. `XWingPublicKey.decode` rejects
keys Go rejects (wrong length, ML-KEM coefficient ≥ q). Like Go, an X25519 component that is a low-order
point is rejected (`IllegalArgumentException` from `XWing`, `HpkeOpenException` from `open`).

| Platform | X-Wing backend |
| --- | --- |
| JVM, Android | BouncyCastle `bcprov-jdk18on` 1.79: ML-KEM-768, X25519, SHAKE256 and SHA3-256 composed per the draft (BouncyCastle's own `xwing` package implements an older draft and is not used). AES-GCM via JCA |
| JS | [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.7.1 `ml_kem768_x25519` (pins `@noble/curves`/`hashes`/`ciphers` 2.4.0). AES-GCM via WebCrypto. The package is ESM-only: Node needs 20.19+ (CommonJS `require` of ESM) |
| iOS 26+, macOS 26+ | CryptoKit `XWingMLKEM768X25519` and `AES.GCM` through the Swift shim |
| iOS 16–25, macOS 13–25 | None |
| Linux, Windows | None yet |

Where there is no backend, `XWing.isAvailable()` is `false` and key generation, `publicKey`,
`encapsulate`, `decapsulate`, `seal` and `open` throw `UnsupportedOperationException`.
`XWing.privateKeyFromSeed` and `XWingPublicKey.decode` work everywhere.

Interoperability vectors and the Go reference live in [`scripts/xwing-vectors`](scripts/xwing-vectors/README.md).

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
