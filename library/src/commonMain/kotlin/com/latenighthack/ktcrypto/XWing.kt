package com.latenighthack.ktcrypto

/**
 * X-Wing, the hybrid post-quantum KEM combining ML-KEM-768 and X25519, as specified by
 * draft-connolly-cfrg-xwing-kem-11 ([XWING_DRAFT]). This is the same construction as Go 1.26's
 * `crypto/hpke` `MLKEM768X25519()` (HPKE KEM id 0x647a), and keys and ciphertexts interoperate with it.
 *
 * - Private key: the 32-byte seed (draft "sk"). It is expanded with SHAKE256 on use.
 * - Public key: 1216 bytes, `pk_M (ML-KEM-768 encapsulation key, 1184) ‖ pk_X (X25519, 32)`.
 * - Ciphertext: 1120 bytes, `ct_M (1088) ‖ ct_X (32)`.
 * - Shared secret: 32 bytes.
 *
 * Available on the JVM, Android, JS, and on iOS 26+ / macOS 26+. Elsewhere (Linux, Windows, older Apple
 * OS versions) [isAvailable] is false and operations that need the KEM throw [UnsupportedOperationException].
 *
 * Like Go, [encapsulate] and [decapsulate] reject an X25519 component whose shared secret would be all
 * zero (a low-order point), throwing [IllegalArgumentException].
 */
object XWing {
    const val XWING_DRAFT = "draft-connolly-cfrg-xwing-kem-11"

    const val SEED_SIZE = 32
    const val PUBLIC_KEY_SIZE = 1216
    const val CIPHERTEXT_SIZE = 1120
    const val SHARED_SECRET_SIZE = 32

    /** Whether this platform has an X-Wing backend. */
    fun isAvailable(): Boolean = xwingBackendAvailable()

    /** A new key pair from a fresh random seed. */
    suspend fun generateKeyPair(): XWingKeyPair {
        requireXWing()
        val privateKey = XWingPrivateKey(RNG.randomBytes(SEED_SIZE))
        return XWingKeyPair(publicKey(privateKey), privateKey)
    }

    /** The private key for a 32-byte [seed]. Throws [IllegalArgumentException] for any other length. */
    suspend fun privateKeyFromSeed(seed: ByteArray): XWingPrivateKey {
        require(seed.size == SEED_SIZE) { "X-Wing seed must be $SEED_SIZE bytes, was ${seed.size}" }
        return XWingPrivateKey(seed.copyOf())
    }

    /** The public key of [privateKey]. */
    suspend fun publicKey(privateKey: XWingPrivateKey): XWingPublicKey {
        requireXWing()
        val encoded = xwingPublicKey(privateKey.seed)
        check(encoded.size == PUBLIC_KEY_SIZE) { "X-Wing backend returned a ${encoded.size}-byte public key" }
        return XWingPublicKey(encoded)
    }

    /** The key pair for a 32-byte [seed]. */
    suspend fun keyPairFromSeed(seed: ByteArray): XWingKeyPair {
        val privateKey = privateKeyFromSeed(seed)
        return XWingKeyPair(publicKey(privateKey), privateKey)
    }

    /** Encapsulates a fresh shared secret to [publicKey]. */
    suspend fun encapsulate(publicKey: XWingPublicKey): XWingEncapsulation {
        requireXWing()
        val encoded = publicKey.bytes
        require(!isLowOrderX25519(encoded, PUBLIC_KEY_SIZE - 32)) { "X-Wing public key has a low-order X25519 component" }
        val result = xwingEncapsulate(encoded)
        check(result.sharedSecret.size == SHARED_SECRET_SIZE && result.ciphertext.size == CIPHERTEXT_SIZE) {
            "X-Wing backend returned malformed encapsulation"
        }
        return result
    }

    /**
     * Recovers the shared secret from [ciphertext]. As in ML-KEM, a tampered ciphertext yields an
     * unrelated secret rather than an error. Throws [IllegalArgumentException] if [ciphertext] is not
     * [CIPHERTEXT_SIZE] bytes or its X25519 component is a low-order point.
     */
    suspend fun decapsulate(privateKey: XWingPrivateKey, ciphertext: ByteArray): ByteArray {
        requireXWing()
        require(ciphertext.size == CIPHERTEXT_SIZE) { "X-Wing ciphertext must be $CIPHERTEXT_SIZE bytes, was ${ciphertext.size}" }
        require(!isLowOrderX25519(ciphertext, CIPHERTEXT_SIZE - 32)) { "X-Wing ciphertext has a low-order X25519 component" }
        val secret = xwingDecapsulate(privateKey.seed, ciphertext)
        check(secret.size == SHARED_SECRET_SIZE) { "X-Wing backend returned a ${secret.size}-byte shared secret" }
        return secret
    }
}

/** An X-Wing private key: its 32-byte seed. */
class XWingPrivateKey internal constructor(internal val seed: ByteArray) {
    /** The 32-byte seed; [XWing.privateKeyFromSeed] restores the key from it. */
    fun encode(): ByteArray = seed.copyOf()

    override fun toString(): String = "XWingPrivateKey(<redacted>)"
}

/** An X-Wing public key (1216 bytes). */
class XWingPublicKey internal constructor(internal val bytes: ByteArray) {
    fun encode(): ByteArray = bytes.copyOf()

    override fun equals(other: Any?): Boolean = other is XWingPublicKey && other.bytes.contentEquals(bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    companion object {
        /**
         * Decodes a 1216-byte public key. Throws [IllegalArgumentException] for another length or an
         * ML-KEM-768 encapsulation key that fails the FIPS 203 modulus check (a coefficient >= q), as Go's
         * `MLKEM768X25519().NewPublicKey` does. Needs no backend, so it also works where
         * [XWing.isAvailable] is false.
         */
        fun decode(encoded: ByteArray): XWingPublicKey {
            require(encoded.size == XWing.PUBLIC_KEY_SIZE) {
                "X-Wing public key must be ${XWing.PUBLIC_KEY_SIZE} bytes, was ${encoded.size}"
            }
            require(isCanonicalMlKem768EncapsulationKey(encoded)) { "X-Wing public key has an invalid ML-KEM-768 component" }
            return XWingPublicKey(encoded.copyOf())
        }
    }
}

class XWingKeyPair(val publicKey: XWingPublicKey, val privateKey: XWingPrivateKey)

/** The result of [XWing.encapsulate]: send [ciphertext], keep [sharedSecret]. */
class XWingEncapsulation(val sharedSecret: ByteArray, val ciphertext: ByteArray)

private const val MLKEM_Q = 3329
private const val MLKEM768_T_BYTES = 1152 // 3 polynomials * 256 coefficients * 12 bits

/** FIPS 203 section 7.2 modulus check: every 12-bit coefficient of the encoded t-hat is below q. */
internal fun isCanonicalMlKem768EncapsulationKey(publicKey: ByteArray): Boolean {
    var i = 0
    while (i < MLKEM768_T_BYTES) {
        val b0 = publicKey[i].toInt() and 0xFF
        val b1 = publicKey[i + 1].toInt() and 0xFF
        val b2 = publicKey[i + 2].toInt() and 0xFF
        if ((b0 or ((b1 and 0x0F) shl 8)) >= MLKEM_Q) return false
        if (((b1 shr 4) or (b2 shl 4)) >= MLKEM_Q) return false
        i += 3
    }
    return true
}

// X25519 u-coordinates (little-endian, top bit masked) whose shared secret is zero for every scalar:
// 0, 1, p - 1, the two points of order 8, and the non-canonical p and p + 1.
private val lowOrderX25519 = listOf(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
).map { hex -> ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() } }

/** Whether the 32 bytes at [offset] encode a low-order X25519 point (RFC 7748: the top bit is ignored). */
internal fun isLowOrderX25519(bytes: ByteArray, offset: Int): Boolean {
    val u = bytes.copyOfRange(offset, offset + 32)
    u[31] = (u[31].toInt() and 0x7F).toByte()
    return lowOrderX25519.any { it.contentEquals(u) }
}

private fun requireXWing() {
    if (!xwingBackendAvailable()) {
        throw UnsupportedOperationException("X-Wing is not available on this platform")
    }
}

// Platform backends. Inputs are validated (sizes, low-order points) before these are called.

internal expect fun xwingBackendAvailable(): Boolean

/** The 1216-byte public key for a 32-byte seed. */
internal expect suspend fun xwingPublicKey(seed: ByteArray): ByteArray

internal expect suspend fun xwingEncapsulate(publicKey: ByteArray): XWingEncapsulation

/** Draft `EncapsulateDerand(pk, eseed)` for known-answer tests; null where the backend cannot do it. */
internal expect suspend fun xwingEncapsulateDerand(publicKey: ByteArray, eseed: ByteArray): XWingEncapsulation?

internal expect suspend fun xwingDecapsulate(seed: ByteArray, ciphertext: ByteArray): ByteArray

/** AES-256-GCM with an explicit 12-byte nonce and a 16-byte tag. Returns `ciphertext ‖ tag`. */
internal expect suspend fun aes256GcmSeal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray

/** Opens `ciphertext ‖ tag`; null if authentication fails. Never returns unauthenticated plaintext. */
internal expect suspend fun aes256GcmOpen(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray?
