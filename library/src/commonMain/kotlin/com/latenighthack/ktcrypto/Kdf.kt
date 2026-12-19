package com.latenighthack.ktcrypto

/** HMAC (RFC 2104). */
object HMAC {
    object SHA256
}

/** HKDF (RFC 5869). */
object HKDF {
    object SHA256
}

/** HMAC-SHA256 of [data] under [key]. Any key length is accepted. Returns 32 bytes. */
expect suspend fun HMAC.SHA256.mac(key: ByteArray, data: ByteArray): ByteArray

/**
 * HKDF-SHA256 extract-and-expand. An empty [salt] means 32 zero bytes, as in RFC 5869.
 * [length] must be in `0..8160` (255 * 32).
 */
expect suspend fun HKDF.SHA256.derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray

private const val SHA256_BLOCK_SIZE = 64
private const val SHA256_SIZE = 32
internal const val HKDF_SHA256_MAX_LENGTH = 255 * SHA256_SIZE

/** HMAC-SHA256 built on [SHA256.digest], for platforms without a better primitive. */
internal suspend fun hmacSha256FromDigest(key: ByteArray, data: ByteArray): ByteArray {
    val normalized = if (key.size > SHA256_BLOCK_SIZE) SHA256.digest(key) else key
    val inner = ByteArray(SHA256_BLOCK_SIZE + data.size)
    val outer = ByteArray(SHA256_BLOCK_SIZE + SHA256_SIZE)

    for (i in 0 until SHA256_BLOCK_SIZE) {
        val k = if (i < normalized.size) normalized[i].toInt() else 0
        inner[i] = (k xor 0x36).toByte()
        outer[i] = (k xor 0x5c).toByte()
    }

    data.copyInto(inner, SHA256_BLOCK_SIZE)
    SHA256.digest(inner).copyInto(outer, SHA256_BLOCK_SIZE)

    return SHA256.digest(outer)
}

/** HKDF-SHA256 on top of any HMAC-SHA256 implementation. */
internal suspend fun hkdfSha256FromMac(
    ikm: ByteArray,
    salt: ByteArray,
    info: ByteArray,
    length: Int,
    mac: suspend (key: ByteArray, data: ByteArray) -> ByteArray,
): ByteArray {
    requireHkdfLength(length)
    if (length == 0) return ByteArray(0)

    val prk = mac(if (salt.isEmpty()) ByteArray(SHA256_SIZE) else salt, ikm)
    val out = ByteArray(length)
    var previous = ByteArray(0)
    var offset = 0
    var counter = 1

    while (offset < length) {
        previous = mac(prk, previous + info + byteArrayOf(counter.toByte()))
        val count = minOf(SHA256_SIZE, length - offset)
        previous.copyInto(out, offset, 0, count)
        offset += count
        counter++
    }

    return out
}

internal fun requireHkdfLength(length: Int) {
    require(length in 0..HKDF_SHA256_MAX_LENGTH) { "HKDF-SHA256 length must be 0..$HKDF_SHA256_MAX_LENGTH, was $length" }
}
