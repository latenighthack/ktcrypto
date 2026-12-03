@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.*

actual suspend fun RNG.randomBytes(bytes: ByteArray): ByteArray = openssl {
    if (bytes.isNotEmpty()) {
        val out = buffer(bytes.size)
        api.RAND_bytes!!.invoke(out, bytes.size).check("RAND_bytes")
        out.bytes(bytes.size).copyInto(bytes)
    }
    bytes
}

actual suspend fun RNG.randomBytes(count: Int): ByteArray = randomBytes(ByteArray(count))
