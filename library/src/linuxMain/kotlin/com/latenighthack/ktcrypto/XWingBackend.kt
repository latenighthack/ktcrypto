package com.latenighthack.ktcrypto

// No X-Wing backend on this target yet: XWing.isAvailable() is false, and XWing / Hpke.XWingSha256Aes256Gcm
// operations throw UnsupportedOperationException (common code checks before calling these).

private fun unsupported(): Nothing = throw UnsupportedOperationException("X-Wing is not available on this platform")

internal actual fun xwingBackendAvailable(): Boolean = false

internal actual suspend fun xwingPublicKey(seed: ByteArray): ByteArray = unsupported()

internal actual suspend fun xwingEncapsulate(publicKey: ByteArray): XWingEncapsulation = unsupported()

internal actual suspend fun xwingEncapsulateDerand(publicKey: ByteArray, eseed: ByteArray): XWingEncapsulation? = unsupported()

internal actual suspend fun xwingDecapsulate(seed: ByteArray, ciphertext: ByteArray): ByteArray = unsupported()

internal actual suspend fun aes256GcmSeal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray = unsupported()

internal actual suspend fun aes256GcmOpen(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray? = unsupported()
