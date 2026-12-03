@file:Suppress("actual_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")

package com.latenighthack.ktcrypto

import com.latenighthack.objclibs.ktcrypto.KtCrypto
import kotlinx.cinterop.*
import platform.Foundation.NSData

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
private val ktCrypto = KtCrypto()

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual val Secp256r1.Companion.ECDH: KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey>
    get() = object : KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey> {
        override suspend fun sharedSecret(privateKey: Secp256r1PrivateKey, publicKey: Secp256r1PublicKey): ByteArray {
            return ktCrypto.ecdh(privateKey.internalKey.toNSData(), publicKey.internalKey.toNSData())?.toByteArray()
                ?: throw IllegalStateException("ECDH failed for validated keys")
        }
    }

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual class Secp256r1PublicKey(val internalKey: ByteArray) : PublicKey {
    actual companion object {}

    actual override suspend fun verify(message: ByteArray, signature: ByteArray): Boolean {
        // nil = malformed signature (wrong length, r/s out of range) or key -> not verified
        return ktCrypto.verify(
            internalKey.toNSData(),
            message.toNSData(),
            signature.toNSData(),
        )?.boolValue ?: false
    }
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun Secp256r1PublicKey.Companion.decode(encodedKey: ByteArray): Secp256r1PublicKey {
    val raw = ktCrypto.decodePublicKey(encodedKey.toNSData())
        ?: throw IllegalArgumentException("Invalid compressed P-256 public key")
    return Secp256r1PublicKey(raw.toByteArray())
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun Secp256r1PublicKey.encode(): ByteArray {
    return ktCrypto.encodePublicKey(internalKey.toNSData())?.toByteArray()
        ?: throw IllegalStateException("Failed to encode P-256 public key")
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual class Secp256r1PrivateKey(val internalKey: ByteArray) : PrivateKey {
    actual companion object {}

    actual override suspend fun sign(message: ByteArray): ByteArray {
        return ktCrypto.sign(internalKey.toNSData(), message.toNSData())?.toByteArray()
            ?: throw IllegalStateException("Signing failed for validated key")
    }
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun Secp256r1PrivateKey.Companion.fromRaw(raw: ByteArray): Secp256r1PrivateKey {
    // T02: also call isValidP256Scalar(raw) here once commonMain has it
    val validated = ktCrypto.fromRawPrivateKey(raw.toNSData())
        ?: throw IllegalArgumentException("Invalid P-256 private scalar")
    return Secp256r1PrivateKey(validated.toByteArray())
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun Secp256r1PrivateKey.encode(): ByteArray {
    return ktCrypto.encodePrivateKey(internalKey.toNSData())?.toByteArray()
        ?: throw IllegalStateException("Failed to encode P-256 private key")
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual class Secp256r1KeyPair(
    actual override val publicKey: Secp256r1PublicKey,
    actual override val privateKey: Secp256r1PrivateKey
) : KeyPair<Secp256r1PublicKey, Secp256r1PrivateKey> {
    actual companion object
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun Secp256r1KeyPair.Companion.generate(): Secp256r1KeyPair {
    val nativePair = ktCrypto.generateKeyPair()

    return Secp256r1KeyPair(
        publicKey = Secp256r1PublicKey((nativePair["publicKey"] as NSData).toByteArray()),
        privateKey = Secp256r1PrivateKey((nativePair["privateKey"] as NSData).toByteArray())
    )
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual suspend fun Secp256r1KeyPair.Companion.fromPrivateKey(raw: ByteArray): Secp256r1KeyPair? {
    // T02: also call isValidP256Scalar(raw) here once commonMain has it
    return ktCrypto.fromPrivateKey(raw.toNSData())?.let { nativePair ->
        Secp256r1KeyPair(
            publicKey = Secp256r1PublicKey((nativePair["publicKey"] as NSData).toByteArray()),
            privateKey = Secp256r1PrivateKey((nativePair["privateKey"] as NSData).toByteArray())
        )
    }
}
