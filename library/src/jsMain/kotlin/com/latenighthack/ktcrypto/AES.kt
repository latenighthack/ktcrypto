package com.latenighthack.ktcrypto

import kotlinx.coroutines.await
import org.khronos.webgl.ArrayBuffer
import org.khronos.webgl.Int8Array
import kotlin.js.Promise

actual suspend fun AESSymmetricKey.Companion.decodeKey(encodedKey: ByteArray): AESSymmetricKey {
    require(encodedKey.size in setOf(16, 24, 32))
    val key = (js("crypto.subtle.importKey('raw', encodedKey, {name: 'AES-GCM'}, true, ['encrypt', 'decrypt'])") as Promise<*>).await()
    return AESSymmetricKey(key.asDynamic())
}

actual suspend fun AESSymmetricKey.encodePublic(): ByteArray {
    val cryptoKey = internalKey
    val bytes = (js("crypto.subtle.exportKey('raw', cryptoKey)") as Promise<*>).await() as ArrayBuffer
    return Int8Array(bytes).unsafeCast<ByteArray>()
}

actual suspend fun AES.Companion.generateKey(bits: Int): AESSymmetricKey {
    require(bits in setOf(128, 192, 256))
    val key = (js("crypto.subtle.generateKey({name: 'AES-GCM', length: bits}, true, ['encrypt', 'decrypt'])") as Promise<*>).await()
    return AESSymmetricKey(key.asDynamic())
}

actual class AESSymmetricKey(val internalKey: dynamic /* CryptoKey */) : SymmetricKey {
    actual companion object
}

actual open class InternalGCM : Cipher<AESSymmetricKey> {
    actual override suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray): ByteArray =
        encrypt(key, clearText, ByteArray(0))

    actual override suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray): ByteArray =
        decrypt(key, cipherText, ByteArray(0))

    actual suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray, aad: ByteArray): ByteArray {
        // Resolve Kotlin properties before entering raw JS; production mangles them.
        val cryptoKey = key.internalKey
        val iv = js("crypto.getRandomValues(new Int8Array(12))").unsafeCast<ByteArray>()
        val bytes = (js("crypto.subtle.encrypt({name: 'AES-GCM', iv: iv, additionalData: aad, tagLength: 128}, cryptoKey, clearText)") as Promise<*>).await() as ArrayBuffer
        return iv + Int8Array(bytes).unsafeCast<ByteArray>()
    }

    actual suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray, aad: ByteArray): ByteArray {
        require(cipherText.size >= 28)
        val cryptoKey = key.internalKey
        val bytes = (js("crypto.subtle.decrypt({name: 'AES-GCM', iv: cipherText.subarray(0, 12), additionalData: aad, tagLength: 128}, cryptoKey, cipherText.subarray(12))") as Promise<*>).await() as ArrayBuffer
        return Int8Array(bytes).unsafeCast<ByteArray>()
    }
}
