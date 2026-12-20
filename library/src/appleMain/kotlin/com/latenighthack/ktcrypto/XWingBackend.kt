package com.latenighthack.ktcrypto

// X-Wing from CryptoKit's XWingMLKEM768X25519 (iOS 26+ / macOS 26+) through the KtCryptoXWing shim in
// native/KtCrypto/XWing.swift. On older OS versions isSupported() is false and common code throws
// UnsupportedOperationException. AES-256-GCM with an explicit nonce uses CryptoKit on every version.

import com.latenighthack.objclibs.ktcrypto.KtCryptoXWing
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSData

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
private val shim = KtCryptoXWing()

@OptIn(ExperimentalForeignApi::class)
private val supported: Boolean by lazy { shim.isSupported() }

internal actual fun xwingBackendAvailable(): Boolean = supported

@OptIn(ExperimentalForeignApi::class)
internal actual suspend fun xwingPublicKey(seed: ByteArray): ByteArray =
    shim.publicKeyFromSeed(seed.toNSData())?.toByteArray()
        ?: throw IllegalStateException("CryptoKit X-Wing key generation failed")

@OptIn(ExperimentalForeignApi::class)
internal actual suspend fun xwingEncapsulate(publicKey: ByteArray): XWingEncapsulation {
    val result = shim.encapsulate(publicKey.toNSData())
        ?: throw IllegalArgumentException("CryptoKit rejected the X-Wing public key")
    val sharedSecret = (result["sharedSecret"] as? NSData)?.toByteArray()
    val ciphertext = (result["ciphertext"] as? NSData)?.toByteArray()
    check(sharedSecret != null && ciphertext != null) { "CryptoKit X-Wing encapsulation returned no result" }
    return XWingEncapsulation(sharedSecret, ciphertext)
}

/** CryptoKit has no derandomized encapsulation. */
internal actual suspend fun xwingEncapsulateDerand(publicKey: ByteArray, eseed: ByteArray): XWingEncapsulation? = null

@OptIn(ExperimentalForeignApi::class)
internal actual suspend fun xwingDecapsulate(seed: ByteArray, ciphertext: ByteArray): ByteArray =
    shim.decapsulate(seed.toNSData(), ciphertext.toNSData())?.toByteArray()
        ?: throw IllegalArgumentException("CryptoKit X-Wing decapsulation failed")

@OptIn(ExperimentalForeignApi::class)
internal actual suspend fun aes256GcmSeal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray =
    shim.gcmSeal(key.toNSData(), nonce.toNSData(), aad.toNSData(), plaintext.toNSData())?.toByteArray()
        ?: throw IllegalStateException("AES-GCM encryption failed for a validated key")

@OptIn(ExperimentalForeignApi::class)
internal actual suspend fun aes256GcmOpen(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray? =
    shim.gcmOpen(key.toNSData(), nonce.toNSData(), aad.toNSData(), ciphertext.toNSData())?.toByteArray()
