@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.*

actual suspend fun SHA256.digest(bytes: ByteArray): ByteArray = openssl {
    val out = buffer(32)
    api.EVP_Digest!!.invoke(
        native(bytes), bytes.size.convert(), out, null, api.EVP_sha256!!.invoke(), null,
    ).check("EVP_Digest")
    out.bytes(32)
}
