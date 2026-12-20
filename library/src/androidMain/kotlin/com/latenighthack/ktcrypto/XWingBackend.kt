package com.latenighthack.ktcrypto

// X-Wing (draft-connolly-cfrg-xwing-kem-11) composed from BouncyCastle's lightweight ML-KEM-768, X25519,
// SHAKE256 and SHA3-256. BouncyCastle's own org.bouncycastle.pqc.crypto.xwing (1.79) implements an older
// draft (different combiner order and private key format), so it is deliberately not used.
// jvmMain and androidMain carry identical copies of this file; change both.

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private val xwingLabel = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)
private const val MLKEM_PUBLIC_KEY_SIZE = 1184
private const val MLKEM_CIPHERTEXT_SIZE = 1088

private class Expanded(val mlkem: MLKEMPrivateKeyParameters, val skX: ByteArray, val pkX: ByteArray)

private fun expand(seed: ByteArray): Expanded {
    val shake = SHAKEDigest(256)
    shake.update(seed, 0, seed.size)
    val expanded = ByteArray(96)
    shake.doFinal(expanded, 0, expanded.size)

    val mlkem = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, expanded.copyOfRange(0, 64))
    val skX = expanded.copyOfRange(64, 96)
    val pkX = ByteArray(32)
    X25519.scalarMultBase(skX, 0, pkX, 0)
    expanded.fill(0)
    return Expanded(mlkem, skX, pkX)
}

private fun combiner(ssM: ByteArray, ssX: ByteArray, ctX: ByteArray, pkX: ByteArray): ByteArray {
    val sha3 = SHA3Digest(256)
    for (part in listOf(ssM, ssX, ctX, pkX, xwingLabel)) sha3.update(part, 0, part.size)
    return ByteArray(32).also { sha3.doFinal(it, 0) }
}

/** X25519 that fails, like Go's crypto/ecdh, when the result is all zero (a low-order point). */
private fun x25519(scalar: ByteArray, u: ByteArray): ByteArray {
    val out = ByteArray(32)
    X25519.scalarMult(scalar, 0, u, 0, out, 0)
    require(out.any { it != 0.toByte() }) { "X25519 produced the all-zero shared secret" }
    return out
}

private fun encapsulate(publicKey: ByteArray, eseed: ByteArray?): XWingEncapsulation {
    val pkM = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, publicKey.copyOfRange(0, MLKEM_PUBLIC_KEY_SIZE))
    val pkX = publicKey.copyOfRange(MLKEM_PUBLIC_KEY_SIZE, publicKey.size)

    val random = SecureRandom()
    val ekX = eseed?.copyOfRange(32, 64) ?: ByteArray(32).also { random.nextBytes(it) }
    val ctX = ByteArray(32).also { X25519.scalarMultBase(ekX, 0, it, 0) }
    val ssX = x25519(ekX, pkX)

    val generator = MLKEMGenerator(random)
    val m = if (eseed != null) {
        generator.internalGenerateEncapsulated(pkM, eseed.copyOfRange(0, 32))
    } else {
        generator.generateEncapsulated(pkM)
    }
    val ssM = m.secret
    val ctM = m.encapsulation

    val ss = combiner(ssM, ssX, ctX, pkX)
    ekX.fill(0)
    ssX.fill(0)
    ssM.fill(0)
    return XWingEncapsulation(ss, ctM + ctX)
}

internal actual fun xwingBackendAvailable(): Boolean = true

internal actual suspend fun xwingPublicKey(seed: ByteArray): ByteArray {
    val e = expand(seed)
    e.skX.fill(0)
    return e.mlkem.publicKey + e.pkX
}

internal actual suspend fun xwingEncapsulate(publicKey: ByteArray): XWingEncapsulation = encapsulate(publicKey, null)

internal actual suspend fun xwingEncapsulateDerand(publicKey: ByteArray, eseed: ByteArray): XWingEncapsulation? =
    encapsulate(publicKey, eseed)

internal actual suspend fun xwingDecapsulate(seed: ByteArray, ciphertext: ByteArray): ByteArray {
    val e = expand(seed)
    val ctX = ciphertext.copyOfRange(MLKEM_CIPHERTEXT_SIZE, ciphertext.size)
    val ssM = MLKEMExtractor(e.mlkem).extractSecret(ciphertext.copyOfRange(0, MLKEM_CIPHERTEXT_SIZE))
    val ssX = x25519(e.skX, ctX)
    val ss = combiner(ssM, ssX, ctX, e.pkX)
    e.skX.fill(0)
    ssX.fill(0)
    ssM.fill(0)
    return ss
}

internal actual suspend fun aes256GcmSeal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
    cipher.updateAAD(aad)
    return cipher.doFinal(plaintext)
}

internal actual suspend fun aes256GcmOpen(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray? {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
    cipher.updateAAD(aad)
    return try {
        cipher.doFinal(ciphertext)
    } catch (e: AEADBadTagException) {
        null
    }
}
