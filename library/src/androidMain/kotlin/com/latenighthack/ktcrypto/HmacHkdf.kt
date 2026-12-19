package com.latenighthack.ktcrypto

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

actual suspend fun HMAC.SHA256.mac(key: ByteArray, data: ByteArray): ByteArray {
    // SecretKeySpec rejects an empty key; HMAC pads an empty key with zeros, so a single zero byte is equivalent.
    val keySpec = SecretKeySpec(if (key.isEmpty()) ByteArray(1) else key, "HmacSHA256")
    return Mac.getInstance("HmacSHA256").run {
        init(keySpec)
        doFinal(data)
    }
}

actual suspend fun HKDF.SHA256.derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
    hkdfSha256FromMac(ikm, salt, info, length) { key, data -> HMAC.SHA256.mac(key, data) }
