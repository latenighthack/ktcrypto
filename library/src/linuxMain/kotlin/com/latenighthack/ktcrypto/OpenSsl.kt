@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import com.latenighthack.ktcrypto.openssl.*
import kotlinx.cinterop.*

/*
 * Helpers around the libcrypto function table. Every OpenSSL object is created and freed inside one of
 * the `use` blocks below; nothing outlives a single call.
 */

/**
 * Runs [block] with the loaded function table and a [MemScope]. Errors OpenSSL queues during the block
 * are discarded, so they cannot confuse other users of this libcrypto on the same thread.
 */
internal inline fun <T> openssl(block: OpenSslScope.() -> T): T {
    val api = requireLibCrypto().pointed
    return memScoped {
        api.ERR_set_mark!!.invoke()
        try {
            OpenSslScope(api, this).block()
        } finally {
            api.ERR_pop_to_mark!!.invoke()
        }
    }
}

internal class OpenSslScope(val api: ktc_libcrypto, val mem: MemScope) {
    fun <T : Any> T?.orFail(what: String): T = this ?: throw IllegalStateException("OpenSSL $what failed")

    fun Int.check(what: String) {
        if (this != 1) throw IllegalStateException("OpenSSL $what failed")
    }

    /** A native copy of [bytes]; valid (non-null) even when empty. */
    fun native(bytes: ByteArray): CPointer<UByteVar> {
        val out = mem.allocArray<UByteVar>(maxOf(bytes.size, 1))
        bytes.forEachIndexed { i, b -> out[i] = b.toUByte() }
        return out
    }

    fun buffer(size: Int): CPointer<UByteVar> = mem.allocArray(maxOf(size, 1))
}

internal fun CPointer<UByteVar>.bytes(size: Int): ByteArray = reinterpret<ByteVar>().readBytes(size)
