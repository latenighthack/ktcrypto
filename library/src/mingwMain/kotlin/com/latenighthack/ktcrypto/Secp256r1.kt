@file:Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")
@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import kotlinx.cinterop.*
import platform.windows.BCryptCloseAlgorithmProvider
import platform.windows.BCryptDeriveKey
import platform.windows.BCryptDestroyKey
import platform.windows.BCryptDestroySecret
import platform.windows.BCryptExportKey
import platform.windows.BCryptFinalizeKeyPair
import platform.windows.BCryptGenerateKeyPair
import platform.windows.BCryptImportKeyPair
import platform.windows.BCryptOpenAlgorithmProvider
import platform.windows.BCryptSecretAgreement
import platform.windows.BCryptSignHash
import platform.windows.BCryptVerifySignature
import platform.windows.NCryptExportKey
import platform.windows.NCryptImportKey
import kotlin.concurrent.Volatile

/*
 * P-256 on CNG. bcrypt does generate, sign, verify and ECDH. ncrypt is used for one thing only: deriving
 * the public point from a bare private scalar, which bcrypt's private key blob needs and cannot compute.
 */

// Documented string constants from bcrypt.h / ncrypt.h (wide-string macros are not in the bindings).
private const val ECDSA_P256_ALGORITHM = "ECDSA_P256"
private const val ECDH_P256_ALGORITHM = "ECDH_P256"
private const val ECC_PUBLIC_BLOB = "ECCPUBLICBLOB"
private const val ECC_PRIVATE_BLOB = "ECCPRIVATEBLOB"
private const val PKCS8_PRIVATE_KEY_BLOB = "PKCS8_PRIVATEKEY"
private const val KDF_RAW_SECRET = "TRUNCATE"

// BCRYPT_ECCKEY_BLOB magics.
private const val ECDH_PUBLIC_P256_MAGIC = 0x314B4345 // ECK1
private const val ECDH_PRIVATE_P256_MAGIC = 0x324B4345 // ECK2
private const val ECDSA_PUBLIC_P256_MAGIC = 0x31534345 // ECS1
private const val ECDSA_PRIVATE_P256_MAGIC = 0x32534345 // ECS2

private const val FIELD_SIZE = 32
private const val BLOB_HEADER_SIZE = 8 // dwMagic, cbKey

/**
 * Builds a BCRYPT_ECCKEY_BLOB: little-endian magic and cbKey, then the 32-byte big-endian values:
 * X, Y for a public key; X, Y, d for a private key.
 */
private fun eccBlob(magic: Int, vararg values: ByteArray): ByteArray {
    val blob = ByteArray(BLOB_HEADER_SIZE + values.sumOf { it.size })
    for (i in 0 until 4) blob[i] = (magic ushr (8 * i)).toByte()
    blob[4] = FIELD_SIZE.toByte()
    var offset = BLOB_HEADER_SIZE
    for (value in values) {
        value.copyInto(blob, offset)
        offset += value.size
    }
    return blob
}

/** Checks an exported ECC blob of [fields] values and returns them without the header. */
private fun eccBlobValues(blob: ByteArray, written: Int, fields: Int): ByteArray {
    check(written == BLOB_HEADER_SIZE + fields * FIELD_SIZE && blob[4].toInt() == FIELD_SIZE) {
        "unexpected ECC key blob layout"
    }
    return blob.copyOfRange(BLOB_HEADER_SIZE, written)
}

/**
 * Derives X || Y from a 32-byte scalar: imports it as PKCS#8 (without a public key) into an ephemeral
 * ncrypt key and exports the public half.
 */
private fun derivePublicPoint(scalar: ByteArray): ByteArray = withKeyStorageProvider { provider ->
    memScoped {
        val key = alloc<ULongVar>()
        key.value = 0u
        val pkcs8 = encodePKCS8Private(scalar)
        try {
            // No parameter list means no key name, so the key is ephemeral and nothing is persisted.
            pkcs8.withPointer { input ->
                checkStatus(
                    NCryptImportKey(
                        provider, 0u, PKCS8_PRIVATE_KEY_BLOB, null, key.ptr, input, pkcs8.size.convert(), 0u,
                    ),
                    "NCryptImportKey($PKCS8_PRIVATE_KEY_BLOB)",
                )
            }
            val blob = ByteArray(BLOB_HEADER_SIZE + 2 * FIELD_SIZE)
            val written = alloc<UIntVar>()
            blob.withPointer { output ->
                checkStatus(
                    NCryptExportKey(
                        key.value, 0u, ECC_PUBLIC_BLOB, null, output, blob.size.convert(), written.ptr, 0u,
                    ),
                    "NCryptExportKey($ECC_PUBLIC_BLOB)",
                )
            }
            eccBlobValues(blob, written.value.toInt(), 2)
        } finally {
            pkcs8.fill(0)
            freeNCryptHandle(key.value)
        }
    }
}

/** Opens a bcrypt algorithm provider, runs [block] and closes it. */
private inline fun <R> withAlgorithm(name: String, block: (algorithm: COpaquePointer) -> R): R = memScoped {
    val algorithm = alloc<COpaquePointerVar>()
    algorithm.value = null
    try {
        checkStatus(BCryptOpenAlgorithmProvider(algorithm.ptr, name, null, 0u), "BCryptOpenAlgorithmProvider($name)")
        block(algorithm.value!!)
    } finally {
        algorithm.value?.let { BCryptCloseAlgorithmProvider(it, 0u) }
    }
}

/** Imports a key blob, runs [block] with the NTSTATUS of the import and the key, and destroys the key. */
private inline fun <R> withKeyBlob(
    algorithm: COpaquePointer,
    blobType: String,
    blob: ByteArray,
    block: (status: Int, key: COpaquePointer?) -> R,
): R = memScoped {
    val key = alloc<COpaquePointerVar>()
    key.value = null
    try {
        val status = blob.withPointer { input ->
            BCryptImportKeyPair(algorithm, null, blobType, key.ptr, input, blob.size.convert(), 0u)
        }
        block(status, key.value)
    } finally {
        key.value?.let { BCryptDestroyKey(it) }
    }
}

/** Imports our private key as a BCRYPT_ECCPRIVATE_BLOB for the algorithm that [magic] belongs to. */
private inline fun <R> withPrivateKey(
    algorithm: COpaquePointer,
    magic: Int,
    publicPoint: ByteArray,
    scalar: ByteArray,
    block: (key: COpaquePointer) -> R,
): R {
    val blob = eccBlob(magic, publicPoint, scalar)
    return try {
        withKeyBlob(algorithm, ECC_PRIVATE_BLOB, blob) { status, key ->
            checkStatus(status, "BCryptImportKeyPair($ECC_PRIVATE_BLOB)")
            block(key!!)
        }
    } finally {
        blob.fill(0)
    }
}

private val ecdhImplementation = object : KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey> {
    override suspend fun sharedSecret(privateKey: Secp256r1PrivateKey, publicKey: Secp256r1PublicKey): ByteArray {
        val ownPoint = privateKey.publicPoint()
        return withAlgorithm(ECDH_P256_ALGORITHM) { algorithm ->
            withPrivateKey(algorithm, ECDH_PRIVATE_P256_MAGIC, ownPoint, privateKey.internalKey) { own ->
                val peerBlob = eccBlob(ECDH_PUBLIC_P256_MAGIC, publicKey.internalKey)
                withKeyBlob(algorithm, ECC_PUBLIC_BLOB, peerBlob) { status, peer ->
                    checkStatus(status, "BCryptImportKeyPair($ECC_PUBLIC_BLOB)")
                    rawSecret(own, peer!!)
                }
            }
        }
    }
}

private fun rawSecret(privateKey: COpaquePointer, publicKey: COpaquePointer): ByteArray = memScoped {
    val secret = alloc<COpaquePointerVar>()
    secret.value = null
    try {
        checkStatus(BCryptSecretAgreement(privateKey, publicKey, secret.ptr, 0u), "BCryptSecretAgreement")
        val out = ByteArray(FIELD_SIZE)
        val written = alloc<UIntVar>()
        out.withPointer { output ->
            checkStatus(
                BCryptDeriveKey(secret.value, KDF_RAW_SECRET, null, output, out.size.convert(), written.ptr, 0u),
                "BCryptDeriveKey",
            )
        }
        check(written.value.toInt() == FIELD_SIZE) { "unexpected shared secret length ${written.value}" }
        // CNG returns the raw secret little-endian; every other platform uses big-endian.
        out.reverse()
        out
    } finally {
        secret.value?.let { BCryptDestroySecret(it) }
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

private fun verifyHash(xy: ByteArray, hash: ByteArray, signature: ByteArray): Boolean =
    withAlgorithm(ECDSA_P256_ALGORITHM) { algorithm ->
        withKeyBlob(algorithm, ECC_PUBLIC_BLOB, eccBlob(ECDSA_PUBLIC_P256_MAGIC, xy)) { status, key ->
            // A key CNG rejects verifies nothing.
            status == 0 && hash.withPointer { digest ->
                signature.withPointer { sig ->
                    BCryptVerifySignature(
                        key, null, digest, hash.size.convert(), sig, signature.size.convert(), 0u,
                    ) == 0
                }
            }
        }
    }

actual suspend fun Secp256r1PublicKey.Companion.decode(encodedKey: ByteArray): Secp256r1PublicKey =
    Secp256r1PublicKey(decompressP256(encodedKey))

actual suspend fun Secp256r1PublicKey.encode(): ByteArray = compressP256(internalKey)

/** [internalKey] is the 32-byte big-endian scalar. */
actual class Secp256r1PrivateKey(val internalKey: ByteArray) : PrivateKey {
    actual companion object {}

    /**
     * X || Y for this scalar, which signing and ECDH need. Set by whoever already knows it, otherwise
     * derived on first use. Concurrent first uses derive the same bytes, so the race is harmless.
     */
    @Volatile
    internal var cachedPublicPoint: ByteArray? = null

    internal fun publicPoint(): ByteArray =
        cachedPublicPoint ?: derivePublicPoint(internalKey).also { cachedPublicPoint = it }

    /** Returns the raw 64-byte r || s, which is CNG's native ECDSA signature format. */
    actual override suspend fun sign(message: ByteArray): ByteArray {
        val hash = sha256(message)
        val point = publicPoint()
        return withAlgorithm(ECDSA_P256_ALGORITHM) { algorithm ->
            withPrivateKey(algorithm, ECDSA_PRIVATE_P256_MAGIC, point, internalKey) { key -> signHash(key, hash) }
        }
    }
}

private fun signHash(key: COpaquePointer, hash: ByteArray): ByteArray = memScoped {
    val signature = ByteArray(2 * FIELD_SIZE)
    val written = alloc<UIntVar>()
    hash.withPointer { digest ->
        signature.withPointer { output ->
            checkStatus(
                BCryptSignHash(key, null, digest, hash.size.convert(), output, signature.size.convert(), written.ptr, 0u),
                "BCryptSignHash",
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

private fun keyPair(publicPoint: ByteArray, scalar: ByteArray): Secp256r1KeyPair {
    val privateKey = Secp256r1PrivateKey(scalar)
    privateKey.cachedPublicPoint = publicPoint.copyOf()
    return Secp256r1KeyPair(Secp256r1PublicKey(publicPoint), privateKey)
}

actual suspend fun Secp256r1KeyPair.Companion.generate(): Secp256r1KeyPair =
    // The key's scalar and point are the same for ECDSA and ECDH; only the blob magic differs.
    withAlgorithm(ECDSA_P256_ALGORITHM) { algorithm ->
        memScoped {
            val key = alloc<COpaquePointerVar>()
            key.value = null
            val blob = ByteArray(BLOB_HEADER_SIZE + 3 * FIELD_SIZE)
            try {
                checkStatus(BCryptGenerateKeyPair(algorithm, key.ptr, 256u, 0u), "BCryptGenerateKeyPair")
                checkStatus(BCryptFinalizeKeyPair(key.value, 0u), "BCryptFinalizeKeyPair")

                val written = alloc<UIntVar>()
                blob.withPointer { output ->
                    checkStatus(
                        BCryptExportKey(
                            key.value, null, ECC_PRIVATE_BLOB, output, blob.size.convert(), written.ptr, 0u,
                        ),
                        "BCryptExportKey($ECC_PRIVATE_BLOB)",
                    )
                }
                // BCRYPT_ECCPRIVATE_BLOB: X, Y, d.
                val values = eccBlobValues(blob, written.value.toInt(), 3)
                try {
                    keyPair(
                        values.copyOfRange(0, 2 * FIELD_SIZE),
                        values.copyOfRange(2 * FIELD_SIZE, 3 * FIELD_SIZE),
                    )
                } finally {
                    values.fill(0)
                }
            } finally {
                blob.fill(0)
                key.value?.let { BCryptDestroyKey(it) }
            }
        }
    }

actual suspend fun Secp256r1KeyPair.Companion.fromPrivateKey(raw: ByteArray): Secp256r1KeyPair? {
    if (!isValidP256Scalar(raw)) return null

    return keyPair(derivePublicPoint(raw), raw.copyOf())
}
