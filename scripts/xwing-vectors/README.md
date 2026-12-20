# X-Wing / HPKE interoperability vectors

The Go reference for ktcrypto's `XWing` and `Hpke.XWingSha256Aes256Gcm`: Go 1.26's `crypto/hpke` with
`MLKEM768X25519()` (X-Wing, KEM `0x647a`), `HKDFSHA256()` and `AES256GCM()`. Use
`GOTOOLCHAIN=go1.26.12`.

X-Wing version: **draft-connolly-cfrg-xwing-kem-11** (seed expanded with SHAKE256 to
`d ‖ z ‖ sk_X`, combiner `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\./" ‖ "/^\")`). Go implements the same
construction for draft-ietf-hpke-pq.

## Files

| File | What |
| --- | --- |
| `testdata/draft-connolly-cfrg-xwing-kem-11.json` | The draft's Appendix C vectors (seed, pk, eseed, ct, ss), copied from the draft text |
| `testdata/draft-ietf-hpke-pq-xwing.json` | The two X-Wing entries of draft-ietf-hpke-pq's vectors, copied from Go's `crypto/hpke/testdata/hpke-pq.json` (their AEAD is ChaCha20-Poly1305) |
| `testdata/vectors.json` | Made by `go run . generate`: key pairs from fixed seeds, Go-sealed messages, negative cases, invalid public keys, and the two files above after Go re-checked them |
| `testdata/kotlin-sealed.json` | Messages sealed by ktcrypto on each platform, each opened by Go before it was added |
| `../../library/src/commonTest/.../XWingVectors.kt` | Generated from the JSON by `go run . kotlin`; every Kotlin target runs it |

`generate` checks everything it writes: the draft KATs (keygen, derandomized encapsulation through
`crypto/mlkem/mlkemtest`, decapsulation), draft-ietf-hpke-pq's shared secrets and key schedule, an
independent RFC 9180 key schedule against `crypto/hpke`, that every seal opens and that every negative
case fails in Go. Seals are randomized, so **regenerating replaces them**; the checked-in files are meant
to stay fixed.

Negative cases cover tampered `enc` (ML-KEM and X25519 parts), ciphertext and tag, truncated and
extended inputs, wrong `info`/`aad`/recipient, and seven low-order X25519 ciphertexts sealed with an AEAD
key derived from `ss_X = 0` (Go rejects these during decapsulation, so ktcrypto does too). One positive
crafted case has the ignored top bit of `ct_X` set (X25519 masks it, the combiner does not).

## Every platform seals, Go opens

`HpkeSealSampleTest` (commonTest) seals three fixed messages and prints them as
`XWING-HPKE-SEALED origin=... name=... seed=... info=... aad=... plaintext=... enc=... ciphertext=...`.
The JUnit XML reports keep that output, and `verify` / `collect` read it:

```sh
./gradlew :library:jvmTest :library:testReleaseUnitTest :library:jsNodeTest :library:jsBrowserTest \
  :library:macosArm64Test :library:iosSimulatorArm64Test --continue
cd scripts/xwing-vectors
R=../../library/build/test-results
GOTOOLCHAIN=go1.26.12 go run . verify $R/*/*.xml          # fresh seals from this run; exit 1 on failure
GOTOOLCHAIN=go1.26.12 go run . collect -out testdata/kotlin-sealed.json $R/*/*.xml   # to pin them
GOTOOLCHAIN=go1.26.12 go run . kotlin                     # regenerate XWingVectors.kt
GOTOOLCHAIN=go1.26.12 go test .                           # re-check vectors.json and kotlin-sealed.json
```

`collect` replaces a message with the same origin and name, so re-collecting refreshes a platform's
entries. Linux and Windows have no X-Wing backend and print nothing.
