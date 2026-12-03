@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.convert
import platform.windows.BCRYPT_USE_SYSTEM_PREFERRED_RNG
import platform.windows.BCryptGenRandom

actual suspend fun RNG.randomBytes(bytes: ByteArray): ByteArray {
    fillRandom(bytes)
    return bytes
}

actual suspend fun RNG.randomBytes(count: Int): ByteArray = randomBytes(ByteArray(count))

private fun fillRandom(bytes: ByteArray) {
    bytes.withPointer { output ->
        checkStatus(
            BCryptGenRandom(null, output, bytes.size.convert(), BCRYPT_USE_SYSTEM_PREFERRED_RNG.convert()),
            "BCryptGenRandom",
        )
    }
}
