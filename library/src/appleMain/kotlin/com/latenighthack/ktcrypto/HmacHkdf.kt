package com.latenighthack.ktcrypto

import com.latenighthack.objclibs.ktcrypto.KtCrypto
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
private val ktCrypto = KtCrypto()

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun HMAC.SHA256.mac(key: ByteArray, data: ByteArray): ByteArray =
    ktCrypto.hmacSha256(key.toNSData(), data.toNSData()).toByteArray()

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun HKDF.SHA256.derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
    requireHkdfLength(length)
    // CryptoKit traps on a zero-length output.
    if (length == 0) return ByteArray(0)

    return ktCrypto.hkdfSha256(ikm.toNSData(), salt.toNSData(), info.toNSData(), length.toLong())?.toByteArray()
        ?: throw IllegalStateException("HKDF-SHA256 failed for validated length")
}
