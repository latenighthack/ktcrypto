package com.latenighthack.ktcrypto

/*
 * Conversion between ktcrypto's wire form of an ECDSA P-256 signature (fixed-width 64-byte raw r‖s) and
 * the DER `SEQUENCE { INTEGER r, INTEGER s }` that the JCA and OpenSSL backends speak.
 */

/** Converts a DER-encoded ECDSA P-256 signature to 64-byte raw r‖s. */
internal fun derToRawSignature(der: ByteArray): ByteArray {
    var offset = 0
    require(der.getOrNull(offset++) == 0x30.toByte()) { "invalid DER signature header" }
    offset++ // sequence length — always short-form for P-256 signatures
    require(der[offset++] == 0x02.toByte()) { "invalid DER signature (r)" }
    val rLen = der[offset++].toInt() and 0xFF
    val r = der.copyOfRange(offset, offset + rLen)
    offset += rLen
    require(der[offset++] == 0x02.toByte()) { "invalid DER signature (s)" }
    val sLen = der[offset++].toInt() and 0xFF
    val s = der.copyOfRange(offset, offset + sLen)
    return leftPad32(r) + leftPad32(s)
}

/**
 * Converts 64-byte raw r‖s to minimal DER. Accepts any 64 bytes, including zero or out-of-range r/s;
 * rejecting those is the verifier's job.
 */
internal fun rawToDerSignature(raw: ByteArray): ByteArray {
    require(raw.size == 64) { "raw signature must be 64 bytes" }
    val body = derInteger(raw.copyOfRange(0, 32)) + derInteger(raw.copyOfRange(32, 64))
    // At most 2 * 35 = 70 bytes, so the length is always short-form.
    return byteArrayOf(0x30, body.size.toByte()) + body
}

/** DER INTEGER for an unsigned big-endian value. */
private fun derInteger(value: ByteArray): ByteArray {
    var start = 0
    while (start < value.size - 1 && value[start] == 0.toByte()) start++
    // A set high bit would read as negative, so prefix a zero byte.
    val pad = if (value[start].toInt() and 0x80 != 0) 1 else 0
    val length = value.size - start + pad
    val out = ByteArray(2 + length)
    out[0] = 0x02
    out[1] = length.toByte()
    value.copyInto(out, 2 + pad, start, value.size)
    return out
}

private fun leftPad32(value: ByteArray): ByteArray {
    var start = 0
    while (start < value.size - 1 && value[start] == 0.toByte()) start++
    val trimmed = value.copyOfRange(start, value.size)
    val out = ByteArray(32)
    val copyLen = minOf(trimmed.size, 32)
    trimmed.copyInto(out, 32 - copyLen, trimmed.size - copyLen, trimmed.size)
    return out
}
