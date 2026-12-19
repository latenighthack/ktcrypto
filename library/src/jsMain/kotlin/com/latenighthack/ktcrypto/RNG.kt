package com.latenighthack.ktcrypto

import org.khronos.webgl.Int8Array

// `globalThis.crypto` is the Web Crypto object in browsers, workers and Node 19+. There is deliberately no
// Math.random fallback: if no CSPRNG exists we throw.
private fun fillSecureRandom(array: Int8Array) {
    js(
        """
    var c = globalThis.crypto;
    if (c === undefined || c === null || typeof c.getRandomValues !== 'function') {
        throw new Error('ktcrypto: no secure random source (globalThis.crypto.getRandomValues is unavailable)');
    }
    c.getRandomValues(array);
    """
    )
}

actual suspend fun RNG.randomBytes(bytes: ByteArray): ByteArray {
    fillSecureRandom(bytes.unsafeCast<Int8Array>())

    return bytes
}

actual suspend fun RNG.randomBytes(count: Int): ByteArray {
    val array = Int8Array(count)

    fillSecureRandom(array)

    return array.unsafeCast<ByteArray>()
}
