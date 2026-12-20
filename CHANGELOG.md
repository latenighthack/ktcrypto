# Changelog

## 0.2.0 (unreleased)

Adds the X-Wing hybrid post-quantum KEM and single-shot HPKE. Additive for the API; every existing
signature and wire format is unchanged. One dependency change on Android (below).

- `XWing` (draft-connolly-cfrg-xwing-kem-11): `generateKeyPair()`, `privateKeyFromSeed(seed)`,
  `keyPairFromSeed(seed)`, `publicKey(privateKey)`, `encapsulate(publicKey)`, `decapsulate(privateKey,
  ciphertext)`, `isAvailable()`. `XWingPrivateKey.encode()` is the 32-byte seed; `XWingPublicKey` is
  1216 bytes (`decode`/`encode`); ciphertexts are 1120 bytes.
- `Hpke.XWingSha256Aes256Gcm.seal(publicKey, info, aad, plaintext): HpkeSealed(enc, ciphertext)` and
  `open(privateKey, enc, info, aad, ciphertext)`: RFC 9180 base mode, KEM `0x647a`, HKDF-SHA256,
  AES-256-GCM. Every open failure throws `HpkeOpenException`.
- Interoperates byte for byte with Go 1.26.12 `crypto/hpke` (`MLKEM768X25519()`, `HKDFSHA256()`,
  `AES256GCM()`), including Go's rejection of public keys with ML-KEM coefficients ≥ q and of
  low-order X25519 components.

| Targets | X-Wing backend |
| --- | --- |
| JVM, Android | BouncyCastle 1.79 lightweight ML-KEM-768, X25519, SHAKE256 and SHA3-256, composed per the draft (BouncyCastle 1.79's own `xwing` package is an older draft). AES-GCM with an explicit nonce via JCA |
| JS | `@noble/post-quantum` 0.7.1 `ml_kem768_x25519` (exact pins of `@noble/curves`, `@noble/hashes`, `@noble/ciphers` 2.4.0); AES-GCM via WebCrypto. ESM-only: Node 20.19+ |
| iOS 26+, macOS 26+ | CryptoKit `XWingMLKEM768X25519` through new `KtCryptoXWing` shim methods (`native/KtCrypto/XWing.swift`), plus CryptoKit AES-GCM with an explicit nonce. Deployment targets stay iOS 16 / macOS 13; the shim checks availability at run time |
| iOS < 26, macOS < 26, Linux, Windows | None: `XWing.isAvailable()` is false and operations throw `UnsupportedOperationException` |

### Android now uses `bcprov-jdk18on` 1.79

The Android variant depended on `org.bouncycastle:bcprov-jdk15on:1.70`, which has no ML-KEM. It now uses
`bcprov-jdk18on:1.79`, as the JVM already did. An Android app that also pulls in `bcprov-jdk15on` gets
duplicate-class errors and must move to `bcprov-jdk18on`. P-256 behavior is unchanged (all Android unit
tests pass).

### Tests

- `scripts/xwing-vectors`: a Go 1.26.12 program that generates and checks the vectors (see its README):
  the draft's Appendix C KATs, draft-ietf-hpke-pq's X-Wing KEM values and key schedule, key pairs from
  fixed seeds, Go-sealed messages, 28 negative cases, invalid public keys, and messages sealed by
  ktcrypto on each platform, which Go opens (`go run . verify` / `go test`).
- commonTest `XWingKemTest`, `XWingValidationTest`, `HpkeXWingTest`, `HpkeSealSampleTest`. The
  derandomized draft encapsulation KAT runs where the backend supports it (JVM, Android, JS).
- Messages sealed on the JVM, Android (unit tests), JS (Node and ChromeHeadless), macOS and the iOS
  simulator were opened by Go and are checked in; every target opens all of them.

## 0.1.1

Additive only; every existing signature and wire format is unchanged.

- `AES.GCM.encrypt(key, clearText, aad)` and `AES.GCM.decrypt(key, cipherText, aad)`: AES-GCM with
  associated data. Output layout is still `iv (12) ‖ ciphertext ‖ tag (16)`; the AAD is authenticated but
  not stored. An empty `aad` is identical to the overloads without it (which now delegate to them), so
  ciphertexts interoperate both ways. A wrong AAD fails with the same authentication-failure error as a
  tampered ciphertext on each platform.
- `HMAC.SHA256.mac(key, data)`.
- `HKDF.SHA256.derive(ikm, salt, info, length)` (RFC 5869; empty salt means 32 zero bytes; `length` in
  `0..8160`, otherwise `IllegalArgumentException`).

| Targets | AES-GCM AAD | HMAC / HKDF |
| --- | --- | --- |
| JVM, Android | `Cipher.updateAAD` | `javax.crypto.Mac`; HKDF built on it |
| JS | WebCrypto `additionalData` | WebCrypto HMAC and HKDF |
| iOS, macOS | CryptoKit `seal`/`open(authenticating:)` through new `KtCrypto.gcmEncrypt/gcmDecrypt(…aad)` shim methods | CryptoKit `HMAC` and `HKDF` through new shim methods |
| Linux | OpenSSL `EVP_*Update` with a null output (AAD) | Common code on `SHA256.digest` |
| Windows | CNG `pbAuthData` | Common code on `SHA256.digest` |

On Apple targets a custom `_aesGCMProvider` only serves calls with empty AAD.

## 0.1.0

Adds macOS, Linux and Windows targets. Wire formats are unchanged (raw 64-byte `r ‖ s` signatures,
33-byte SEC1 compressed public keys, 32-byte raw private scalars, AES-GCM `iv ‖ ct ‖ tag`).

### New targets and backends

| Targets | Backend |
| --- | --- |
| `macosArm64`, `macosX64` (macOS 13+) | The CryptoKit Swift shim and CommonCrypto, as on iOS |
| `linuxX64`, `linuxArm64` | The distribution's OpenSSL 3 `libcrypto.so.3`, loaded with `dlopen` at run time |
| `mingwX64` (Windows 10+) | CNG: `bcrypt.dll` for all operations, plus `ncrypt.dll` to derive a public key from a private scalar |

### `KtCrypto.isAvailable()`

New common API. It is `false` only on Linux when `libcrypto.so.3` (OpenSSL 3) cannot be loaded, and
every operation then throws `UnsupportedOperationException`.

### Source changes behind the new targets

- **Apple:** `iosMain` and `iosTest` moved to `appleMain` and `appleTest`, shared by iOS and macOS.
  No API change.
- **Signature encoding:** the raw↔DER helpers moved to common code. JVM and Android behavior is
  unchanged.
- **Public keys:** SEC1 P-256 point decompression and compression are now available in common code,
  for backends that need X and Y.

### Linux safety

- `libcrypto.so.3` is opened with `RTLD_LOCAL`, and every function is resolved with `dlsym` on that
  handle only, never from the global scope.
- Nothing links against OpenSSL, and a shared library containing ktcrypto exports no OpenSSL symbols.
- A two-OpenSSL test runs the suite with a second, aborting "OpenSSL" preloaded.
- Only `libcrypto.so.3` is loaded. Fedora 45 and later ship OpenSSL 4 (`libcrypto.so.4`) by default.
  There, install `openssl3-libs`, or `KtCrypto.isAvailable()` is `false`. OpenSSL 4 support is
  planned for the next release.

### Tests

- Cross-platform agreement vectors, including signatures made on the JVM, macOS, Linux and JS.
- Linux: a system with no `libcrypto.so.3`, and a symbol check of a shared library.
- Windows: ECDH byte order and private scalar import.
- CI now also runs `macosArm64Test`, `linuxX64Test`, the `linuxArm64` test binary and
  `mingwX64Test`.

### Verification status

- **Windows:** the `windows-latest` CI job (`mingwX64Test`, run 47185787138 on `031e43c`, the first
  real Windows run) passed all 57 tests. That includes deriving a public key from a PKCS#8 blob
  without one, the ECDH byte order, and AES-192-GCM. Under Wine, which has no elliptic curves in
  `ncrypt` and no AES-192-GCM, only the rest of the suite runs; use Wine as a quick local check.
- **Linux on GitHub runners:** on `ubuntu-24.04`, the suite passed natively on `linuxX64`. On
  `ubuntu-24.04-arm`, the `linuxArm64` binary, built on x64, passed (58 tests each). The
  two-OpenSSL and missing-libcrypto checks passed on both, and the symbol check on x64.
- **Fullhouse consumers**, run on 2026-12-03 against `23ead8c`:
  - **Setup:** `./fh deps publish` in workspace mode built `ktcrypto`, `lockers` (kitkit, HEAD
    `461e8af`) and `social` (HEAD `e4a4578`) against the candidate. This compiled their JVM,
    Android, JS and iOS variants, and `./fh deps check` passed.
  - **Consumer tests:** `social` `jvmTest` passed (141 tests) and `kitkit` `jvmTest` passed (244
    tests).
  - **Fullhouse targets:** `./fh verify --target core`, `server`, `core-js`, `android` and `ios`
    all passed.
  - **Not covered:** neither consumer uses the macOS, Linux or Windows targets yet.
- **Linux**, in Docker on a Mac: the suite passed on `linuxX64` and `linuxArm64` under Ubuntu 24.04
  and Fedora 43, as did the two-OpenSSL run, the missing-libcrypto test and the symbol check.

## 0.0.10

Fixes a hang in `derive`, makes every platform agree on which P-256 private keys are valid, and
stops the iOS backend from crashing the process on malformed input. Wire formats are unchanged
(raw 64-byte `r ‖ s` signatures, 33-byte SEC1 compressed public keys, AES-GCM `iv ‖ ct ‖ tag`).

### `Secp256r1KeyPair.derive`: one rule on every platform

`derive(seq)` no longer loops forever. It now follows one rule, implemented in common code:

1. `root = privateKey.encode()`, which must be 32 bytes.
2. For `s = seq, seq + 1, ...`: `candidate = SHA256(root ‖ s as 8 bytes big-endian)`.
3. Accept the first `candidate` with `1 ≤ candidate ≤ n − 1` (P-256 group order `n`), compared as
   an unsigned big-endian integer in common Kotlin.
4. Return `(fromPrivateKey(candidate), s)`. If `s` would pass `ULong.MAX_VALUE`, throw
   `IllegalStateException` instead of wrapping to 0.

Compatibility: when the first candidate is valid, which is every sequence number except about
1 in 2^32, the result is the same as 0.0.9 on every platform. In the rare invalid case, iOS
stopped hanging, JS stopped throwing, and the JVM and Android now return the next sequence
number's key instead of a key whose `encode()` was not a valid P-256 scalar.

### Private-key range is the same on every platform

`Secp256r1KeyPair.fromPrivateKey` returns `null`, and `Secp256r1PrivateKey.fromRaw` throws
`IllegalArgumentException`, unless the input is 32 bytes with `1 ≤ d ≤ n − 1`. The check runs in
common code before any platform API is called.

- **JVM and Android:** this is a behavior change. BouncyCastle used to accept `d = 0`, `d ≥ n`
  and inputs of other lengths, and built keys from them (with `d ≥ n`, a public key for
  `d mod n` but an `encode()` of the unreduced `d`).
- **JS:** returns `null` or throws before `importKey`, instead of a WebCrypto rejection.
- **iOS:** `fromRaw` now validates its input. Previously it stored any bytes and failed later.

### iOS no longer crashes on bad input

The CryptoKit shim no longer uses `try!` or force-unwraps. Bad input now fails the call:

| Operation | Bad input | Result (every platform) |
| --- | --- | --- |
| `Secp256r1PublicKey.decode` | not a valid compressed point | throws `IllegalArgumentException` |
| `verify` | signature not 64 bytes, or `r`/`s` out of range | returns `false` |
| `sign`, `ECDH.sharedSecret`, `AES.GCM.encrypt` | (inputs already validated) | never fail; an internal failure throws `IllegalStateException` |
| `AESSymmetricKey.decodeKey` | not 16, 24 or 32 bytes | throws `IllegalArgumentException` |
| `AES.GCM.decrypt` | shorter than 28 bytes, or authentication fails | throws (JVM and JS keep their existing types; iOS throws `IllegalArgumentException` instead of a plain `Exception`) |

Related changes on other platforms, made so that the table holds on all of them:

- **JVM and Android:**
  - `verify` returns `false` for a signature that is not exactly 64 bytes, and for one that
    BouncyCastle rejects as malformed (`r` or `s` of 0 or `≥ n`). It used to throw, or build a DER
    signature from a truncated value.
  - `decodeKey` now checks the key length.
  - `decode` reports every bad point as `IllegalArgumentException`.
- **JS:**
  - `verify` returns `false` for a signature that is not 64 bytes.
  - `decode` requires a 33-byte compressed point (prefix `02` or `03`) and reports a WebCrypto
    rejection as `IllegalArgumentException`. It previously also accepted 65-byte uncompressed
    points; the JVM still does.

### Tests

A new `commonTest` suite runs on `jvmTest`, `jsBrowserTest`, `testReleaseUnitTest` and
`iosSimulatorArm64Test`. It covers:

- the `derive` rule, with injected digests and three fixed vectors that use real SHA-256;
- the scalar range;
- each malformed-input row above;
- the existing ECDH and AES-GCM interoperability vectors, which moved from the JVM and JS test
  sets.

### Consumer searches

Searched `social` and `kitkit` (both on ktcrypto 0.0.9) on 2026-12-02:

- **`derive`:** no calls in either repository. `Secp256r1PrivateKey.fromRaw` is also unused.
- **Specific JCA exceptions around ktcrypto calls:** there are two `catch` sites. Neither changes
  behavior:
  - `kitkit` `server/.../session/v1/SessionServiceImpl.kt:715` catches
    `java.security.SignatureException` around `verify`. A malformed signature now makes `verify`
    return `false`, which leads to the same `INVALID_SEQUENCE` result and recovery material as
    the `catch`.
  - `social` `login/core/service/.../LoginServiceImpl.kt:169-171` catches
    `IllegalArgumentException` and `GeneralSecurityException` around `fromPrivateKey` and turns
    them into `null`. An invalid scalar now returns `null` directly.
- **Other call sites:** every other one either catches `Exception`, handles a `null` from
  `fromPrivateKey`, or passes keys that were themselves produced by ktcrypto.
- **iOS shim:** no Swift code in either repository uses the `KtCrypto` shim directly.

Fullhouse consumer verification, run on 2026-12-02 against this release candidate:

- **Setup:** `./fh deps publish` in workspace mode built `ktcrypto`, `lockers` (kitkit, HEAD
  `461e8af`) and `social` (HEAD `e4a4578`) against the candidate. This compiled their JVM,
  Android, JS and iOS variants, and `./fh deps check` passed.
- **Consumer tests:** with the candidate resolved, `social` `jvmTest` passed (141 tests) and
  `kitkit` `jvmTest` passed (244 tests).
- **Fullhouse targets:** `./fh verify --target core`, `server`, `core-js`, `android` and `ios`
  all passed.
