@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.*
import platform.windows.BCryptCreateHash
import platform.windows.BCryptDestroyHash
import platform.windows.BCryptFinishHash
import platform.windows.BCryptHashData

actual suspend fun SHA256.digest(bytes: ByteArray): ByteArray = sha256(bytes)

// The one-shot BCryptHash is missing from the Kotlin/Native mingw sysroot (neither bcrypt.h nor
// libbcrypt.a has it), so this uses the create/update/finish calls on the same pseudo-handle.
internal fun sha256(bytes: ByteArray): ByteArray = memScoped {
    val hash = alloc<COpaquePointerVar>()
    hash.value = null
    try {
        checkStatus(BCryptCreateHash(sha256AlgHandle, hash.ptr, null, 0u, null, 0u, 0u), "BCryptCreateHash")
        bytes.withPointer { input ->
            checkStatus(BCryptHashData(hash.value, input, bytes.size.convert(), 0u), "BCryptHashData")
        }
        val digest = ByteArray(32)
        digest.withPointer { output ->
            checkStatus(BCryptFinishHash(hash.value, output, 32u, 0u), "BCryptFinishHash")
        }
        digest
    } finally {
        hash.value?.let { BCryptDestroyHash(it) }
    }
}
