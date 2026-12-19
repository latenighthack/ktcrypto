package com.latenighthack.ktcrypto

actual suspend fun HMAC.SHA256.mac(key: ByteArray, data: ByteArray): ByteArray = hmacSha256FromDigest(key, data)

actual suspend fun HKDF.SHA256.derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
    hkdfSha256FromMac(ikm, salt, info, length, ::hmacSha256FromDigest)
