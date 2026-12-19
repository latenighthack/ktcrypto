@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import com.latenighthack.ktcrypto.openssl.*
import kotlinx.cinterop.*

private const val IV_SIZE = 12
private const val TAG_SIZE = 16

private fun isAesKeySize(size: Int) = size == 16 || size == 24 || size == 32

actual suspend fun AESSymmetricKey.Companion.decodeKey(encodedKey: ByteArray): AESSymmetricKey {
    requireLibCrypto()
    require(isAesKeySize(encodedKey.size)) { "AES key must be 16, 24 or 32 bytes, was ${encodedKey.size}" }
    return AESSymmetricKey(encodedKey.copyOf())
}

actual suspend fun AESSymmetricKey.encodePublic(): ByteArray {
    requireLibCrypto()
    return internalKey.copyOf()
}

actual suspend fun AES.Companion.generateKey(bits: Int): AESSymmetricKey =
    AESSymmetricKey(RNG.randomBytes(bits / 8))

actual class AESSymmetricKey(val internalKey: ByteArray) : SymmetricKey {
    actual companion object
}

private fun OpenSslScope.gcmCipher(keySize: Int) = when (keySize) {
    16 -> api.EVP_aes_128_gcm!!.invoke()
    24 -> api.EVP_aes_192_gcm!!.invoke()
    32 -> api.EVP_aes_256_gcm!!.invoke()
    else -> throw IllegalArgumentException("AES key must be 16, 24 or 32 bytes, was $keySize")
}

private inline fun <T> OpenSslScope.withCipherContext(block: (CPointer<EVP_CIPHER_CTX>) -> T): T {
    val context = api.EVP_CIPHER_CTX_new!!.invoke().orFail("EVP_CIPHER_CTX_new")
    return try {
        block(context)
    } finally {
        api.EVP_CIPHER_CTX_free!!.invoke(context)
    }
}

/** Wire format: iv(12) ‖ ciphertext ‖ tag(16). */
actual open class InternalGCM : Cipher<AESSymmetricKey> {
    actual override suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray): ByteArray =
        encrypt(key, clearText, ByteArray(0))

    actual override suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray): ByteArray =
        decrypt(key, cipherText, ByteArray(0))

    actual suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray, aad: ByteArray): ByteArray {
        val iv = RNG.randomBytes(IV_SIZE)
        return openssl {
            val cipher = gcmCipher(key.internalKey.size)
            withCipherContext { context ->
                api.EVP_EncryptInit_ex!!.invoke(context, cipher, null, null, null).check("EVP_EncryptInit_ex")
                api.EVP_CIPHER_CTX_ctrl!!.invoke(context, EVP_CTRL_GCM_SET_IVLEN, IV_SIZE, null).check("set IV length")
                api.EVP_EncryptInit_ex!!.invoke(context, null, null, native(key.internalKey), native(iv))
                    .check("EVP_EncryptInit_ex")

                val written = mem.alloc<IntVar>()
                if (aad.isNotEmpty()) {
                    // A null output buffer makes the update call consume AAD rather than plaintext.
                    api.EVP_EncryptUpdate!!.invoke(context, null, written.ptr, native(aad), aad.size)
                        .check("EVP_EncryptUpdate (aad)")
                }
                val out = buffer(clearText.size)
                if (clearText.isNotEmpty()) {
                    api.EVP_EncryptUpdate!!.invoke(context, out, written.ptr, native(clearText), clearText.size)
                        .check("EVP_EncryptUpdate")
                    check(written.value == clearText.size) { "unexpected AES-GCM output length" }
                }
                // GCM has no padding: final writes nothing, but needs a valid pointer.
                api.EVP_EncryptFinal_ex!!.invoke(context, buffer(TAG_SIZE), written.ptr).check("EVP_EncryptFinal_ex")

                val tag = buffer(TAG_SIZE)
                api.EVP_CIPHER_CTX_ctrl!!.invoke(context, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag).check("get tag")
                iv + out.bytes(clearText.size) + tag.bytes(TAG_SIZE)
            }
        }
    }

    actual suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray, aad: ByteArray): ByteArray = openssl {
        require(cipherText.size >= IV_SIZE + TAG_SIZE) { "AES-GCM input is shorter than 28 bytes" }
        val iv = cipherText.copyOfRange(0, IV_SIZE)
        val body = cipherText.copyOfRange(IV_SIZE, cipherText.size - TAG_SIZE)
        val tag = cipherText.copyOfRange(cipherText.size - TAG_SIZE, cipherText.size)
        val cipher = gcmCipher(key.internalKey.size)

        withCipherContext { context ->
            api.EVP_DecryptInit_ex!!.invoke(context, cipher, null, null, null).check("EVP_DecryptInit_ex")
            api.EVP_CIPHER_CTX_ctrl!!.invoke(context, EVP_CTRL_GCM_SET_IVLEN, IV_SIZE, null).check("set IV length")
            api.EVP_DecryptInit_ex!!.invoke(context, null, null, native(key.internalKey), native(iv))
                .check("EVP_DecryptInit_ex")

            val written = mem.alloc<IntVar>()
            if (aad.isNotEmpty()) {
                api.EVP_DecryptUpdate!!.invoke(context, null, written.ptr, native(aad), aad.size)
                    .check("EVP_DecryptUpdate (aad)")
            }
            val out = buffer(body.size)
            if (body.isNotEmpty()) {
                api.EVP_DecryptUpdate!!.invoke(context, out, written.ptr, native(body), body.size)
                    .check("EVP_DecryptUpdate")
                check(written.value == body.size) { "unexpected AES-GCM output length" }
            }
            api.EVP_CIPHER_CTX_ctrl!!.invoke(context, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, native(tag)).check("set tag")
            // The plaintext is released only if the tag authenticates.
            require(api.EVP_DecryptFinal_ex!!.invoke(context, buffer(TAG_SIZE), written.ptr) == 1) {
                "AES-GCM decryption failed"
            }
            out.bytes(body.size)
        }
    }
}
