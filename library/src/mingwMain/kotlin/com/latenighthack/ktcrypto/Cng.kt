@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.*
import platform.windows.NCryptFreeObject
import platform.windows.NCryptOpenStorageProvider

/*
 * Shared helpers for the CNG (bcrypt.dll / ncrypt.dll) backend. No CNG handle outlives the call that
 * created it: key classes hold raw bytes and every operation imports them again.
 * The ncrypt helpers below serve only public key derivation (Secp256r1.kt).
 */

// Pseudo-handles (Windows 10+). The mingw-w64 headers in the Kotlin/Native sysroot do not define these
// macros. Values from Microsoft's "CNG Algorithm Pseudo-handles" table:
// https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles
private const val SHA256_ALG_HANDLE_VALUE = 0x00000041L
private const val AES_GCM_ALG_HANDLE_VALUE = 0x000001E1L

internal val sha256AlgHandle: COpaquePointer get() = SHA256_ALG_HANDLE_VALUE.toCPointer<COpaque>()!!
internal val aesGcmAlgHandle: COpaquePointer get() = AES_GCM_ALG_HANDLE_VALUE.toCPointer<COpaque>()!!

// MS_KEY_STORAGE_PROVIDER, not exposed by platform.windows.
private const val KEY_STORAGE_PROVIDER = "Microsoft Software Key Storage Provider"

/** Throws [IllegalStateException] unless the NTSTATUS / SECURITY_STATUS is success. */
internal fun checkStatus(status: Int, operation: String) {
    check(status == 0) { "$operation failed with status 0x${status.toUInt().toString(16).padStart(8, '0')}" }
}

/**
 * Runs [block] with a pointer to the array's contents. An empty array has no addressable element on
 * Kotlin/Native, so it gets a 1-byte scratch buffer: CNG still receives a non-null pointer, which
 * matters because a null output pointer turns several calls into size queries.
 */
internal inline fun <R> ByteArray.withPointer(block: (CPointer<UByteVar>) -> R): R {
    val target = if (isEmpty()) ByteArray(1) else this
    return target.usePinned { block(it.addressOf(0).reinterpret()) }
}

/** Opens the software key storage provider, runs [block] and frees the provider. */
internal inline fun <R> withKeyStorageProvider(block: (provider: ULong) -> R): R = memScoped {
    val handle = alloc<ULongVar>()
    handle.value = 0u
    try {
        openKeyStorageProvider(handle.ptr)
        block(handle.value)
    } finally {
        freeNCryptHandle(handle.value)
    }
}

/** NCryptFreeObject, skipping the null handle left behind when creation failed. */
internal fun freeNCryptHandle(handle: ULong) {
    if (handle != 0uL) NCryptFreeObject(handle)
}

internal fun openKeyStorageProvider(handle: CPointer<ULongVar>) {
    checkStatus(NCryptOpenStorageProvider(handle, KEY_STORAGE_PROVIDER, 0u), "NCryptOpenStorageProvider")
}
