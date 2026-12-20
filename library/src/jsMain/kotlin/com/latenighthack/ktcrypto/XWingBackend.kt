package com.latenighthack.ktcrypto

// X-Wing from @noble/post-quantum's ml_kem768_x25519 (hybrid.js), which implements
// draft-connolly-cfrg-xwing-kem (seed-only private keys, SHAKE256 expansion, SHA3-256 combiner with the
// label last). The package and its @noble dependencies are pinned in library/build.gradle.kts.
// AES-256-GCM uses WebCrypto.

import kotlinx.coroutines.await
import org.khronos.webgl.ArrayBuffer
import org.khronos.webgl.Int8Array
import org.khronos.webgl.Uint8Array
import kotlin.coroutines.cancellation.CancellationException
import kotlin.js.Promise

@JsModule("@noble/post-quantum/hybrid.js")
@JsNonModule
private external object NobleHybrid {
    val ml_kem768_x25519: dynamic
}

private fun ByteArray.toUint8Array(): Uint8Array {
    val i8 = unsafeCast<Int8Array>()
    return Uint8Array(i8.buffer, i8.byteOffset, i8.length)
}

private fun Uint8Array.toByteArray(): ByteArray {
    // Copy: noble may reuse or zero its buffers.
    val copy = Int8Array(length)
    copy.set(Int8Array(buffer, byteOffset, length))
    return copy.unsafeCast<ByteArray>()
}

internal actual fun xwingBackendAvailable(): Boolean = true

internal actual suspend fun xwingPublicKey(seed: ByteArray): ByteArray =
    NobleHybrid.ml_kem768_x25519.getPublicKey(seed.toUint8Array()).unsafeCast<Uint8Array>().toByteArray()

private fun encapsulate(publicKey: ByteArray, eseed: ByteArray?): XWingEncapsulation {
    val kem = NobleHybrid.ml_kem768_x25519
    val result = if (eseed == null) kem.encapsulate(publicKey.toUint8Array()) else kem.encapsulate(publicKey.toUint8Array(), eseed.toUint8Array())
    return XWingEncapsulation(
        result.sharedSecret.unsafeCast<Uint8Array>().toByteArray(),
        result.cipherText.unsafeCast<Uint8Array>().toByteArray(),
    )
}

internal actual suspend fun xwingEncapsulate(publicKey: ByteArray): XWingEncapsulation = encapsulate(publicKey, null)

internal actual suspend fun xwingEncapsulateDerand(publicKey: ByteArray, eseed: ByteArray): XWingEncapsulation? =
    encapsulate(publicKey, eseed)

internal actual suspend fun xwingDecapsulate(seed: ByteArray, ciphertext: ByteArray): ByteArray =
    NobleHybrid.ml_kem768_x25519.decapsulate(ciphertext.toUint8Array(), seed.toUint8Array()).unsafeCast<Uint8Array>().toByteArray()

private suspend fun importAesGcmKey(key: ByteArray, usage: String): dynamic =
    (js("crypto.subtle.importKey('raw', key, {name: 'AES-GCM'}, false, [usage])") as Promise<*>).await()

internal actual suspend fun aes256GcmSeal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
    val cryptoKey = importAesGcmKey(key, "encrypt")
    val bytes = (js("crypto.subtle.encrypt({name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128}, cryptoKey, plaintext)") as Promise<*>).await() as ArrayBuffer
    return Int8Array(bytes).unsafeCast<ByteArray>()
}

internal actual suspend fun aes256GcmOpen(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray? {
    val cryptoKey = importAesGcmKey(key, "decrypt")
    val promise = js("crypto.subtle.decrypt({name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128}, cryptoKey, ciphertext)") as Promise<*>
    val bytes = try {
        promise.await() as ArrayBuffer
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        // WebCrypto rejects with an OperationError when the tag does not verify.
        return null
    }
    return Int8Array(bytes).unsafeCast<ByteArray>()
}
