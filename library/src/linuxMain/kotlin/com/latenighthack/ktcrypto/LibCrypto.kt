@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import com.latenighthack.ktcrypto.openssl.*
import kotlinx.cinterop.*
import kotlin.concurrent.Volatile

internal const val LIBCRYPTO_NAME = "libcrypto.so.3"

private const val MINIMUM_VERSION = 0x30000000uL

/** Outcome of trying to load libcrypto: either the function table or why there is none. */
internal sealed class LibCryptoLoad {
    class Loaded(val api: CPointer<ktc_libcrypto>) : LibCryptoLoad()
    class Unavailable(val reason: String) : LibCryptoLoad()
}

/**
 * dlopens [library] and resolves every function from that handle. A successfully loaded library and its
 * table live for the rest of the process.
 */
internal fun loadLibCrypto(library: String): LibCryptoLoad {
    val handle = ktc_dlopen(library)
        ?: return LibCryptoLoad.Unavailable("cannot load $library: ${ktc_dlerror()?.toKString()}")

    val api = nativeHeap.allocArray<ByteVar>(ktc_libcrypto_size().toInt()).reinterpret<ktc_libcrypto>()
    fun fail(reason: String): LibCryptoLoad {
        nativeHeap.free(api)
        ktc_dlclose(handle)
        return LibCryptoLoad.Unavailable(reason)
    }

    ktc_resolve(handle, api)?.let { return fail("$library is missing symbol ${it.toKString()}") }

    val version = api.pointed.OpenSSL_version_num!!.invoke().toULong()
    if (version < MINIMUM_VERSION) {
        return fail("$library is OpenSSL ${version.toString(16)}; OpenSSL 3 or later is required")
    }
    return LibCryptoLoad.Loaded(api)
}

private val systemLibCrypto: Lazy<LibCryptoLoad> = lazy { loadLibCrypto(LIBCRYPTO_NAME) }

/** Replaced only by tests, to exercise a missing library in-process. */
@Volatile
internal var libCryptoSource: Lazy<LibCryptoLoad> = systemLibCrypto

internal actual fun isCryptoBackendAvailable(): Boolean = libCryptoSource.value is LibCryptoLoad.Loaded

/** The function table, or [UnsupportedOperationException] naming the missing library or symbol. */
internal fun requireLibCrypto(): CPointer<ktc_libcrypto> = when (val load = libCryptoSource.value) {
    is LibCryptoLoad.Loaded -> load.api
    is LibCryptoLoad.Unavailable -> throw UnsupportedOperationException(load.reason)
}
