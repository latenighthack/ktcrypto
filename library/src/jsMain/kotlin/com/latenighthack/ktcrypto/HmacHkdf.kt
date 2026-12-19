package com.latenighthack.ktcrypto

import kotlinx.coroutines.await
import org.khronos.webgl.ArrayBuffer
import org.khronos.webgl.Int8Array
import kotlin.js.Promise

actual suspend fun HMAC.SHA256.mac(key: ByteArray, data: ByteArray): ByteArray {
    // WebCrypto rejects importing a zero-length HMAC key; HMAC pads an empty key with zeros, so one zero byte is equivalent.
    val keyBytes = if (key.isEmpty()) ByteArray(1) else key
    val cryptoKey = (js("crypto.subtle.importKey('raw', keyBytes, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign'])") as Promise<*>).await()
    val bytes = (js("crypto.subtle.sign('HMAC', cryptoKey, data)") as Promise<*>).await() as ArrayBuffer
    return Int8Array(bytes).unsafeCast<ByteArray>()
}

actual suspend fun HKDF.SHA256.derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
    requireHkdfLength(length)
    if (length == 0) return ByteArray(0)

    val bits = length * 8
    val cryptoKey = (js("crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])") as Promise<*>).await()
    val bytes = (js("crypto.subtle.deriveBits({name: 'HKDF', hash: 'SHA-256', salt: salt, info: info}, cryptoKey, bits)") as Promise<*>).await() as ArrayBuffer
    return Int8Array(bytes).unsafeCast<ByteArray>()
}
