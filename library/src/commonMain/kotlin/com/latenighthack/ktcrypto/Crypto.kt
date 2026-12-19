@file:Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")

package com.latenighthack.ktcrypto

/** Library-wide queries. */
object KtCrypto {
    /**
     * Whether the platform's crypto backend can be used. Always true except on Linux, where it is false
     * if `libcrypto.so.3` (OpenSSL 3) cannot be loaded; every operation then throws
     * [UnsupportedOperationException]. Apps can probe this at startup.
     */
    fun isAvailable(): Boolean = isCryptoBackendAvailable()
}

internal expect fun isCryptoBackendAvailable(): Boolean

interface Digest

object SHA256 : Digest

expect suspend fun SHA256.digest(bytes: ByteArray): ByteArray

object RNG

expect suspend fun RNG.randomBytes(bytes: ByteArray): ByteArray
expect suspend fun RNG.randomBytes(count: Int): ByteArray

interface SymmetricKey
interface Cipher<Key : SymmetricKey> {
    suspend fun encrypt(key: Key, clearText: ByteArray): ByteArray
    suspend fun decrypt(key: Key, cipherText: ByteArray): ByteArray
}

expect class AESSymmetricKey : SymmetricKey {
    companion object {}
}

interface PublicKey {
    suspend fun verify(message: ByteArray, signature: ByteArray): Boolean
}

interface PrivateKey {
    suspend fun sign(message: ByteArray): ByteArray
}

interface KeyPair<PublicType : PublicKey, PrivateType : PrivateKey> {
    val publicKey: PublicType
    val privateKey: PrivateType
}

interface KeyAgreement<PublicKeyType : PublicKey, PrivateKeyType : PrivateKey> {
    suspend fun sharedSecret(privateKey: PrivateKeyType, publicKey: PublicKeyType): ByteArray
}

class AES {
    object GCM : InternalGCM()

    companion object {}
}

expect open class InternalGCM() : Cipher<AESSymmetricKey> {
    override suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray): ByteArray
    override suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray): ByteArray

    /**
     * Encrypts [clearText], authenticating [aad] (additional authenticated data) that is not encrypted
     * and not part of the output. Output is `iv(12) ‖ ciphertext ‖ tag(16)`, the same layout as the
     * overload without [aad]; an empty [aad] gives exactly that overload's behavior.
     */
    suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray, aad: ByteArray): ByteArray

    /**
     * Decrypts the output of [encrypt], requiring the same [aad]. A wrong [aad], key or tampered input
     * fails with the platform's existing authentication-failure error, as the overload without [aad] does.
     */
    suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray, aad: ByteArray): ByteArray
}

expect suspend fun AES.Companion.generateKey(bits: Int = 256): AESSymmetricKey

expect suspend fun AESSymmetricKey.Companion.decodeKey(encodedKey: ByteArray): AESSymmetricKey
expect suspend fun AESSymmetricKey.encodePublic(): ByteArray

class Secp256r1 {
    companion object {}
}

expect val Secp256r1.Companion.ECDH: KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey>

expect class Secp256r1PublicKey : PublicKey {
    companion object {}

    override suspend fun verify(message: ByteArray, signature: ByteArray): Boolean
}

expect suspend fun Secp256r1PublicKey.Companion.decode(encodedKey: ByteArray): Secp256r1PublicKey
expect suspend fun Secp256r1PublicKey.encode(): ByteArray

expect class Secp256r1PrivateKey : PrivateKey {
    companion object {}

    override suspend fun sign(message: ByteArray): ByteArray
}

expect suspend fun Secp256r1PrivateKey.Companion.fromRaw(raw: ByteArray): Secp256r1PrivateKey
expect suspend fun Secp256r1PrivateKey.encode(): ByteArray

expect class Secp256r1KeyPair : KeyPair<Secp256r1PublicKey, Secp256r1PrivateKey> {
    companion object {}

    override val publicKey: Secp256r1PublicKey
    override val privateKey: Secp256r1PrivateKey
}

expect suspend fun Secp256r1KeyPair.Companion.generate(): Secp256r1KeyPair
expect suspend fun Secp256r1KeyPair.Companion.fromPrivateKey(raw: ByteArray): Secp256r1KeyPair?

suspend fun Secp256r1KeyPair.derive(seq: ULong): Pair<Secp256r1KeyPair, ULong> {
    val root = this.privateKey.encode()
    require(root.size == 32) { "root private key must be 32 bytes" }

    val (candidate, usedSeq) = deriveScalar(root, seq) { SHA256.digest(it) }
    val keyPair = Secp256r1KeyPair.fromPrivateKey(candidate)
        ?: throw IllegalStateException("platform rejected valid scalar")

    return Pair(keyPair, usedSeq)
}

// n, the order of the P-256 base point, big-endian.
private val p256Order = intArrayOf(
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
)

/** True iff [bytes] is exactly 32 bytes and, as an unsigned big-endian integer, 1 <= value <= n - 1. */
internal fun isValidP256Scalar(bytes: ByteArray): Boolean {
    if (bytes.size != 32) return false

    if (bytes.all { it == 0.toByte() }) return false

    // Must be strictly less than n.
    for (i in 0 until 32) {
        val b = bytes[i].toInt() and 0xFF
        val n = p256Order[i]
        if (b < n) return true
        if (b > n) return false
    }

    return false // equal to n
}

/**
 * Finds the first valid P-256 scalar of SHA-256-style `digest(root || s)` for s = [seq], [seq]+1, ...,
 * where s is encoded as 8 big-endian bytes. Returns the scalar and the s that produced it.
 * Throws [IllegalStateException] rather than wrapping if no valid scalar exists up to ULong.MAX_VALUE.
 */
internal suspend fun deriveScalar(
    root: ByteArray,
    seq: ULong,
    digest: suspend (ByteArray) -> ByteArray,
): Pair<ByteArray, ULong> {
    val buf = ByteArray(root.size + 8)
    root.copyInto(buf)

    var s = seq

    while (true) {
        for (i in 1..8) {
            buf[buf.size - i] = (s shr (i - 1) * 8 and 255u).toByte()
        }

        val candidate = digest(buf)
        if (isValidP256Scalar(candidate)) {
            return Pair(candidate, s)
        }

        if (s == ULong.MAX_VALUE) {
            throw IllegalStateException("no valid derived scalar before sequence overflow")
        }

        s++
    }
}

private val pkcs8Prefix = listOf(
    48,
    65,
    2,
    1,
    0,
    48,
    19,
    6,
    7,
    42,
    134,
    72,
    206,
    61,
    2,
    1,
    6,
    8,
    42,
    134,
    72,
    206,
    61,
    3,
    1,
    7,
    4,
    39,
    48,
    37,
    2,
    1,
    1,
    4,
    32
)
    .map { it.toByte() }
    .toByteArray()

fun encodePKCS8Private(rawKey: ByteArray): ByteArray {
    if (rawKey.size != 32) {
        throw Exception("invalid key size")
    }

    val buf = ByteArray(pkcs8Prefix.size + rawKey.size)
    pkcs8Prefix.copyInto(buf)
    rawKey.copyInto(buf, pkcs8Prefix.size)
    return buf
}
