@file:Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")
@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.*
import platform.windows.BCryptCloseAlgorithmProvider
import platform.windows.BCryptDestroyKey
import platform.windows.BCryptImportKeyPair
import platform.windows.BCryptOpenAlgorithmProvider
import platform.windows.BCryptVerifySignature
import platform.windows.NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG
import platform.windows.NCryptCreatePersistedKey
import platform.windows.NCryptDeriveKey
import platform.windows.NCryptExportKey
import platform.windows.NCryptFinalizeKey
import platform.windows.NCryptImportKey
import platform.windows.NCryptSecretAgreement
import platform.windows.NCryptSetProperty
import platform.windows.NCryptSignHash

// Documented string constants from bcrypt.h / ncrypt.h (wide-string macros are not in the bindings).
private const val ECDSA_P256_ALGORITHM = "ECDSA_P256"
private const val ECDH_P256_ALGORITHM = "ECDH_P256"
private const val ECC_PUBLIC_BLOB = "ECCPUBLICBLOB"
private const val ECC_PRIVATE_BLOB = "ECCPRIVATEBLOB"
private const val PKCS8_PRIVATE_KEY_BLOB = "PKCS8_PRIVATEKEY"
private const val EXPORT_POLICY_PROPERTY = "Export Policy"
private const val KDF_RAW_SECRET = "TRUNCATE"

// BCRYPT_ECCKEY_BLOB magics for public keys.
private const val ECDH_PUBLIC_P256_MAGIC = 0x314B4345
private const val ECDSA_PUBLIC_P256_MAGIC = 0x31534345

private const val FIELD_SIZE = 32
private const val BLOB_HEADER_SIZE = 8 // dwMagic, cbKey

/** Builds a BCRYPT_ECCPUBLIC_BLOB: little-endian magic and cbKey, then X and Y big-endian. */
private fun eccPublicBlob(magic: Int, xy: ByteArray): ByteArray {
    val blob = ByteArray(BLOB_HEADER_SIZE + 2 * FIELD_SIZE)
    for (i in 0 until 4) blob[i] = (magic ushr (8 * i)).toByte()
    blob[4] = FIELD_SIZE.toByte()
    xy.copyInto(blob, BLOB_HEADER_SIZE)
    return blob
}

/** Exports an NCrypt ECC key as a blob holding [fields] 32-byte values and returns them without the header. */
private fun exportEccBlob(key: ULong, blobType: String, fields: Int): ByteArray = memScoped {
    val blob = ByteArray(BLOB_HEADER_SIZE + fields * FIELD_SIZE)
    val written = alloc<UIntVar>()
    blob.withPointer { output ->
        checkStatus(
            NCryptExportKey(key, 0u, blobType, null, output, blob.size.convert(), written.ptr, 0u),
            "NCryptExportKey($blobType)",
        )
    }
    check(written.value.toInt() == blob.size && blob[4].toInt() == FIELD_SIZE) { "unexpected $blobType layout" }
    blob.copyOfRange(BLOB_HEADER_SIZE, blob.size)
}

private inline fun <R> withImportedKey(provider: ULong, blobType: String, blob: ByteArray, block: (ULong) -> R): R =
    memScoped {
        val key = alloc<ULongVar>()
        key.value = 0u
        try {
            // No parameter list means no key name, so the key is ephemeral and nothing is persisted.
            blob.withPointer { input ->
                checkStatus(
                    NCryptImportKey(provider, 0u, blobType, null, key.ptr, input, blob.size.convert(), 0u),
                    "NCryptImportKey($blobType)",
                )
            }
            block(key.value)
        } finally {
            freeNCryptHandle(key.value)
        }
    }

/** Imports a 32-byte scalar as PKCS#8 (without a public key) into an ephemeral key. */
private inline fun <R> withPrivateKey(provider: ULong, scalar: ByteArray, block: (ULong) -> R): R {
    val pkcs8 = encodePKCS8Private(scalar)
    return try {
        withImportedKey(provider, PKCS8_PRIVATE_KEY_BLOB, pkcs8, block)
    } finally {
        pkcs8.fill(0)
    }
}

private val ecdhImplementation = object : KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey> {
    override suspend fun sharedSecret(privateKey: Secp256r1PrivateKey, publicKey: Secp256r1PublicKey): ByteArray =
        withKeyStorageProvider { provider ->
            withPrivateKey(provider, privateKey.internalKey) { own ->
                val blob = eccPublicBlob(ECDH_PUBLIC_P256_MAGIC, publicKey.internalKey)
                withImportedKey(provider, ECC_PUBLIC_BLOB, blob) { peer -> rawSecret(own, peer) }
            }
        }
}

private fun rawSecret(privateKey: ULong, publicKey: ULong): ByteArray = memScoped {
    val secret = alloc<ULongVar>()
    secret.value = 0u
    try {
        checkStatus(NCryptSecretAgreement(privateKey, publicKey, secret.ptr, 0u), "NCryptSecretAgreement")
        val out = ByteArray(FIELD_SIZE)
        val written = alloc<UIntVar>()
        out.withPointer { output ->
            checkStatus(
                NCryptDeriveKey(secret.value, KDF_RAW_SECRET, null, output, out.size.convert(), written.ptr, 0u),
                "NCryptDeriveKey",
            )
        }
        check(written.value.toInt() == FIELD_SIZE) { "unexpected shared secret length ${written.value}" }
        // CNG returns the raw secret little-endian; every other platform uses big-endian.
        out.reverse()
        out
    } finally {
        freeNCryptHandle(secret.value)
    }
}

actual val Secp256r1.Companion.ECDH: KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey> get() = ecdhImplementation

/** [internalKey] is the point as 64 bytes X || Y. */
actual class Secp256r1PublicKey(val internalKey: ByteArray) : PublicKey {
    actual companion object {}

    actual override suspend fun verify(message: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != 2 * FIELD_SIZE) return false
        // r and s must both be in [1, n - 1].
        if (!isValidP256Scalar(signature.copyOfRange(0, FIELD_SIZE))) return false
        if (!isValidP256Scalar(signature.copyOfRange(FIELD_SIZE, 2 * FIELD_SIZE))) return false

        return verifyHash(internalKey, sha256(message), signature)
    }
}

private fun verifyHash(xy: ByteArray, hash: ByteArray, signature: ByteArray): Boolean = memScoped {
    val algorithm = alloc<COpaquePointerVar>()
    val key = alloc<COpaquePointerVar>()
    algorithm.value = null
    key.value = null
    try {
        checkStatus(
            BCryptOpenAlgorithmProvider(algorithm.ptr, ECDSA_P256_ALGORITHM, null, 0u),
            "BCryptOpenAlgorithmProvider",
        )
        val blob = eccPublicBlob(ECDSA_PUBLIC_P256_MAGIC, xy)
        val imported = blob.withPointer { input ->
            BCryptImportKeyPair(algorithm.value, null, ECC_PUBLIC_BLOB, key.ptr, input, blob.size.convert(), 0u)
        }
        // A key CNG rejects verifies nothing.
        if (imported != 0) return@memScoped false

        hash.withPointer { digest ->
            signature.withPointer { sig ->
                BCryptVerifySignature(
                    key.value, null, digest, hash.size.convert(), sig, signature.size.convert(), 0u,
                ) == 0
            }
        }
    } finally {
        key.value?.let { BCryptDestroyKey(it) }
        algorithm.value?.let { BCryptCloseAlgorithmProvider(it, 0u) }
    }
}

actual suspend fun Secp256r1PublicKey.Companion.decode(encodedKey: ByteArray): Secp256r1PublicKey =
    Secp256r1PublicKey(decompressP256(encodedKey))

actual suspend fun Secp256r1PublicKey.encode(): ByteArray = compressP256(internalKey)

/** [internalKey] is the 32-byte big-endian scalar. */
actual class Secp256r1PrivateKey(val internalKey: ByteArray) : PrivateKey {
    actual companion object {}

    /** Returns the raw 64-byte r || s, which is CNG's native ECDSA signature format. */
    actual override suspend fun sign(message: ByteArray): ByteArray {
        val hash = sha256(message)
        return withKeyStorageProvider { provider ->
            withPrivateKey(provider, internalKey) { key -> signHash(key, hash) }
        }
    }
}

private fun signHash(key: ULong, hash: ByteArray): ByteArray = memScoped {
    val signature = ByteArray(2 * FIELD_SIZE)
    val written = alloc<UIntVar>()
    hash.withPointer { digest ->
        signature.withPointer { output ->
            checkStatus(
                NCryptSignHash(key, null, digest, hash.size.convert(), output, signature.size.convert(), written.ptr, 0u),
                "NCryptSignHash",
            )
        }
    }
    check(written.value.toInt() == signature.size) { "unexpected signature length ${written.value}" }
    signature
}

actual suspend fun Secp256r1PrivateKey.Companion.fromRaw(raw: ByteArray): Secp256r1PrivateKey {
    require(isValidP256Scalar(raw)) { "invalid P-256 private key scalar" }
    return Secp256r1PrivateKey(raw.copyOf())
}

actual suspend fun Secp256r1PrivateKey.encode(): ByteArray = internalKey.copyOf()

actual class Secp256r1KeyPair(
    actual override val publicKey: Secp256r1PublicKey,
    actual override val privateKey: Secp256r1PrivateKey
) : KeyPair<Secp256r1PublicKey, Secp256r1PrivateKey> {
    actual companion object
}

actual suspend fun Secp256r1KeyPair.Companion.generate(): Secp256r1KeyPair = withKeyStorageProvider { provider ->
    memScoped {
        val key = alloc<ULongVar>()
        key.value = 0u
        try {
            // A null key name makes the key ephemeral.
            checkStatus(
                NCryptCreatePersistedKey(provider, key.ptr, ECDH_P256_ALGORITHM, null, 0u, 0u),
                "NCryptCreatePersistedKey",
            )
            // The private scalar can only be exported if the policy allows it before finalizing.
            val policy = alloc<UIntVar>()
            policy.value = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG.convert()
            checkStatus(
                NCryptSetProperty(key.value, EXPORT_POLICY_PROPERTY, policy.ptr.reinterpret(), 4u, 0u),
                "NCryptSetProperty",
            )
            checkStatus(NCryptFinalizeKey(key.value, 0u), "NCryptFinalizeKey")

            // BCRYPT_ECCPRIVATE_BLOB: X, Y, d.
            val fields = exportEccBlob(key.value, ECC_PRIVATE_BLOB, 3)
            try {
                Secp256r1KeyPair(
                    Secp256r1PublicKey(fields.copyOfRange(0, 2 * FIELD_SIZE)),
                    Secp256r1PrivateKey(fields.copyOfRange(2 * FIELD_SIZE, 3 * FIELD_SIZE)),
                )
            } finally {
                fields.fill(0)
            }
        } finally {
            freeNCryptHandle(key.value)
        }
    }
}

actual suspend fun Secp256r1KeyPair.Companion.fromPrivateKey(raw: ByteArray): Secp256r1KeyPair? {
    if (!isValidP256Scalar(raw)) return null

    val publicKey = withKeyStorageProvider { provider ->
        withPrivateKey(provider, raw) { key -> exportEccBlob(key, ECC_PUBLIC_BLOB, 2) }
    }
    return Secp256r1KeyPair(Secp256r1PublicKey(publicKey), Secp256r1PrivateKey(raw.copyOf()))
}
