package com.latenighthack.ktcrypto

/*
 * SEC1 point (de)compression for P-256: y^2 = x^3 - 3x + b (mod p).
 *
 * Public keys are public data, so nothing here is constant-time. Do NOT reuse this arithmetic for secrets.
 *
 * A field element is a LongArray of 8 little-endian 32-bit words (each in 0..2^32-1), always fully
 * reduced, i.e. in [0, p). Multiplication is 8x8 schoolbook into 16 words, followed by the NIST P-256
 * fast reduction (FIPS 186-4, appendix D.2.3).
 */

private const val WORD_MASK = 0xFFFFFFFFL

// p = 2^256 - 2^224 + 2^192 + 2^96 - 1, little-endian words.
private val P = longArrayOf(WORD_MASK, WORD_MASK, WORD_MASK, 0L, 0L, 0L, 1L, WORD_MASK)

// (p + 1) / 4, little-endian words. Since p = 3 (mod 4), a^((p+1)/4) is a square root of a if one exists.
private val SQRT_EXPONENT = longArrayOf(0L, 0L, 0x40000000L, 0L, 0L, 0x40000000L, 0xC0000000L, 0x3FFFFFFFL)

// The curve coefficient b.
private val B = longArrayOf(
    0x27D2604BL, 0x3BCE3C3EL, 0xCC53B0F6L, 0x651D06B0L,
    0x769886BCL, 0xB3EBBD55L, 0xAA3A93E7L, 0x5AC635D8L,
)

/**
 * Decompresses a 33-byte SEC1 compressed P-256 point into 64 bytes X || Y (32 bytes each, big-endian).
 *
 * @throws IllegalArgumentException if the length is not 33, the prefix is not 02 or 03, x >= p, or no
 * point on the curve has that x coordinate.
 */
internal fun decompressP256(encoded: ByteArray): ByteArray {
    require(encoded.size == 33) { "compressed P-256 point must be 33 bytes" }
    val prefix = encoded[0].toInt()
    require(prefix == 2 || prefix == 3) { "compressed P-256 point must start with 02 or 03" }

    val x = p256FieldFromBytes(encoded, 1)
    require(!isAtLeastP(x)) { "P-256 x coordinate out of range" }

    // a = x^3 - 3x + b
    val x3 = p256Multiply(p256Multiply(x, x), x)
    val a = reduce(LongArray(8) { x3[it] - 3 * x[it] + B[it] })

    var y = p256SquareRootCandidate(a)
    require(p256Multiply(y, y).contentEquals(a)) { "point is not on the P-256 curve" }

    // The two roots are y and p - y; p is odd, so they have opposite parity. (P-256 has no y = 0.)
    if ((y[0] and 1L).toInt() != (prefix and 1)) {
        val root = y
        y = reduce(LongArray(8) { -root[it] })
    }

    val out = ByteArray(64)
    encoded.copyInto(out, 0, 1, 33)
    for (i in 0 until 32) {
        out[63 - i] = (y[i / 4] ushr (i % 4 * 8)).toByte()
    }
    return out
}

/**
 * Compresses 64 bytes X || Y into a 33-byte SEC1 point: 02 (Y even) or 03 (Y odd), then X.
 * The point is not checked against the curve equation.
 *
 * @throws IllegalArgumentException if [xy] is not 64 bytes.
 */
internal fun compressP256(xy: ByteArray): ByteArray {
    require(xy.size == 64) { "uncompressed P-256 coordinates must be 64 bytes" }
    val out = ByteArray(33)
    out[0] = (2 or (xy[63].toInt() and 1)).toByte()
    xy.copyInto(out, 1, 0, 32)
    return out
}

/** Reads 32 big-endian bytes at [offset] as 8 little-endian words. The result is not reduced. */
internal fun p256FieldFromBytes(bytes: ByteArray, offset: Int = 0): LongArray {
    val words = LongArray(8)
    for (i in 0 until 32) {
        val b = bytes[offset + 31 - i].toLong() and 0xFF
        words[i / 4] = words[i / 4] or (b shl (i % 4 * 8))
    }
    return words
}

/** a * b mod p. */
internal fun p256Multiply(a: LongArray, b: LongArray): LongArray {
    val c = LongArray(16)
    for (i in 0 until 8) {
        var carry = 0uL
        for (j in 0 until 8) {
            // (2^32-1)^2 + 2 * (2^32-1) = 2^64-1, so this cannot overflow.
            val t = a[i].toULong() * b[j].toULong() + c[i + j].toULong() + carry
            c[i + j] = t.toLong() and WORD_MASK
            carry = t shr 32
        }
        c[i + 8] = carry.toLong()
    }

    // NIST fast reduction: T + 2*S1 + 2*S2 + S3 + S4 - D1 - D2 - D3 - D4, summed word by word.
    return reduce(
        longArrayOf(
            c[0] + c[8] + c[9] - c[11] - c[12] - c[13] - c[14],
            c[1] + c[9] + c[10] - c[12] - c[13] - c[14] - c[15],
            c[2] + c[10] + c[11] - c[13] - c[14] - c[15],
            c[3] + 2 * c[11] + 2 * c[12] + c[13] - c[15] - c[8] - c[9],
            c[4] + 2 * c[12] + 2 * c[13] + c[14] - c[9] - c[10],
            c[5] + 2 * c[13] + 2 * c[14] + c[15] - c[10] - c[11],
            c[6] + 3 * c[14] + 2 * c[15] + c[13] - c[8] - c[9],
            c[7] + 3 * c[15] + c[8] - c[10] - c[11] - c[12] - c[13],
        )
    )
}

/**
 * Reduces sum(words[i] * 2^(32i)) into [0, p). The words may be negative or exceed 32 bits (small
 * multiples of 32-bit values). Modifies and returns [words].
 */
private fun reduce(words: LongArray): LongArray {
    // The value is words + top * 2^256, where top is a small signed number.
    var top = propagateCarries(words)

    while (top < 0) {
        for (i in 0 until 8) words[i] += P[i]
        top += propagateCarries(words)
    }
    while (top > 0 || isAtLeastP(words)) {
        for (i in 0 until 8) words[i] -= P[i]
        top += propagateCarries(words)
    }
    return words
}

/** Normalizes each word to 32 bits and returns the signed carry out of the top word. */
private fun propagateCarries(words: LongArray): Long {
    var carry = 0L
    for (i in 0 until 8) {
        val t = words[i] + carry
        words[i] = t and WORD_MASK
        carry = t shr 32 // arithmetic shift: borrows propagate as -1
    }
    return carry
}

private fun isAtLeastP(words: LongArray): Boolean {
    for (i in 7 downTo 0) {
        if (words[i] != P[i]) return words[i] > P[i]
    }
    return true
}

/** a^((p+1)/4) mod p by square-and-multiply. A square root of [a] only if [a] is a quadratic residue. */
private fun p256SquareRootCandidate(a: LongArray): LongArray {
    var result = longArrayOf(1, 0, 0, 0, 0, 0, 0, 0)
    for (bit in 255 downTo 0) {
        result = p256Multiply(result, result)
        if ((SQRT_EXPONENT[bit / 32] ushr (bit % 32)) and 1L == 1L) {
            result = p256Multiply(result, a)
        }
    }
    return result
}
