@file:Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")
@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.*
import platform.posix.memset
import platform.windows.BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO
import platform.windows.BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION
import platform.windows.BCryptDecrypt
import platform.windows.BCryptDestroyKey
import platform.windows.BCryptEncrypt
import platform.windows.BCryptGenerateSymmetricKey

private const val IV_SIZE = 12
private const val TAG_SIZE = 16

actual class AESSymmetricKey(val internalKey: ByteArray) : SymmetricKey {
    actual companion object
}

actual suspend fun AESSymmetricKey.Companion.decodeKey(encodedKey: ByteArray): AESSymmetricKey {
    require(encodedKey.size == 16 || encodedKey.size == 24 || encodedKey.size == 32) {
        "AES key must be 16, 24 or 32 bytes, was ${encodedKey.size}"
    }
    return AESSymmetricKey(encodedKey)
}

actual suspend fun AESSymmetricKey.encodePublic(): ByteArray = internalKey

actual suspend fun AES.Companion.generateKey(bits: Int): AESSymmetricKey =
    AESSymmetricKey(RNG.randomBytes(bits / 8))

actual open class InternalGCM : Cipher<AESSymmetricKey> {
    /** Returns iv(12) || ciphertext || tag(16). */
    actual override suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray): ByteArray =
        encrypt(key, clearText, ByteArray(0))

    actual override suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray): ByteArray =
        decrypt(key, cipherText, ByteArray(0))

    actual suspend fun encrypt(key: AESSymmetricKey, clearText: ByteArray, aad: ByteArray): ByteArray {
        val iv = RNG.randomBytes(IV_SIZE)
        val cipherText = ByteArray(clearText.size)
        val tag = ByteArray(TAG_SIZE)

        checkStatus(gcm(true, key.internalKey, iv, aad, clearText, cipherText, tag), "BCryptEncrypt")

        return iv + cipherText + tag
    }

    actual suspend fun decrypt(key: AESSymmetricKey, cipherText: ByteArray, aad: ByteArray): ByteArray {
        require(cipherText.size >= IV_SIZE + TAG_SIZE) { "AES-GCM decryption failed: ciphertext too short" }

        val iv = cipherText.copyOfRange(0, IV_SIZE)
        val body = cipherText.copyOfRange(IV_SIZE, cipherText.size - TAG_SIZE)
        val tag = cipherText.copyOfRange(cipherText.size - TAG_SIZE, cipherText.size)
        val clearText = ByteArray(body.size)

        require(gcm(false, key.internalKey, iv, aad, body, clearText, tag) == 0) { "AES-GCM decryption failed" }

        return clearText
    }
}

/**
 * One AES-GCM operation, authenticating [aad]. [output] must be the same size as [input]; [tag] is written when encrypting and
 * checked when decrypting. Returns the NTSTATUS of BCryptEncrypt / BCryptDecrypt.
 */
private fun gcm(
    encrypt: Boolean,
    key: ByteArray,
    iv: ByteArray,
    aad: ByteArray,
    input: ByteArray,
    output: ByteArray,
    tag: ByteArray,
): Int = memScoped {
    val handle = alloc<COpaquePointerVar>()
    handle.value = null
    try {
        key.withPointer { secret ->
            checkStatus(
                BCryptGenerateSymmetricKey(aesGcmAlgHandle, handle.ptr, null, 0u, secret, key.size.convert(), 0u),
                "BCryptGenerateSymmetricKey",
            )
        }
        iv.withPointer { ivPointer ->
            aad.withPointer { aadPointer ->
                tag.withPointer { tagPointer ->
                    // BCRYPT_INIT_AUTH_MODE_INFO
                    val info = alloc<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>()
                    memset(info.ptr, 0, sizeOf<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>().convert())
                    info.cbSize = sizeOf<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>().convert()
                    info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION.convert()
                    info.pbNonce = ivPointer
                    info.cbNonce = iv.size.convert()
                    info.pbTag = tagPointer
                    info.cbTag = tag.size.convert()
                    info.pbAuthData = if (aad.isEmpty()) null else aadPointer
                    info.cbAuthData = aad.size.convert()

                    val written = alloc<UIntVar>()
                    input.withPointer { source ->
                        output.withPointer { target ->
                            val status = if (encrypt) {
                                BCryptEncrypt(
                                    handle.value, source, input.size.convert(), info.ptr, null, 0u,
                                    target, output.size.convert(), written.ptr, 0u,
                                )
                            } else {
                                BCryptDecrypt(
                                    handle.value, source, input.size.convert(), info.ptr, null, 0u,
                                    target, output.size.convert(), written.ptr, 0u,
                                )
                            }
                            if (status == 0) check(written.value.toInt() == output.size) { "short AES-GCM output" }
                            status
                        }
                    }
                }
            }
        }
    } finally {
        handle.value?.let { BCryptDestroyKey(it) }
    }
}
