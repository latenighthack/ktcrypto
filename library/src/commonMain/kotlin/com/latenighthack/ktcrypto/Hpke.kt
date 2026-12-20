package com.latenighthack.ktcrypto

import kotlin.coroutines.cancellation.CancellationException

/** HPKE (RFC 9180). */
object Hpke {
    /**
     * HPKE base mode with KEM X-Wing (0x647a, see [XWing]), KDF HKDF-SHA256 (0x0001) and AEAD AES-256-GCM
     * (0x0002), single-shot: one message per encapsulation (sequence number 0). Byte-for-byte compatible
     * with Go 1.26 `crypto/hpke` using `MLKEM768X25519()`, `HKDFSHA256()` and `AES256GCM()`:
     * [seal] matches `NewSender(pk, kdf, aead, info)` then `Sender.Seal(aad, plaintext)`, and [open]
     * matches `NewRecipient(enc, sk, kdf, aead, info)` then `Recipient.Open(aad, ciphertext)`.
     *
     * Needs an X-Wing backend ([XWing.isAvailable]); otherwise both throw [UnsupportedOperationException].
     */
    object XWingSha256Aes256Gcm {
        const val KEM_ID = 0x647a
        const val KDF_ID = 0x0001
        const val AEAD_ID = 0x0002

        /** Size of [HpkeSealed.enc]. */
        const val ENC_SIZE = XWing.CIPHERTEXT_SIZE

        /** AEAD tag size: [HpkeSealed.ciphertext] is this much longer than the plaintext. */
        const val TAG_SIZE = 16

        private val suiteId = hpkeSuiteId(KEM_ID, KDF_ID, AEAD_ID)

        /**
         * Encrypts [plaintext] to [publicKey], binding [info] (key-schedule context) and [aad] (associated
         * data). Both may be empty. Send [HpkeSealed.enc], [HpkeSealed.ciphertext], and whatever the
         * recipient needs to reconstruct [info] and [aad].
         */
        suspend fun seal(publicKey: XWingPublicKey, info: ByteArray, aad: ByteArray, plaintext: ByteArray): HpkeSealed {
            val encapsulation = XWing.encapsulate(publicKey)
            val (key, nonce) = hpkeKeySchedule(suiteId, encapsulation.sharedSecret, info, 32)
            val ciphertext = aes256GcmSeal(key, nonce, aad, plaintext)
            return HpkeSealed(encapsulation.ciphertext, ciphertext)
        }

        /**
         * Decrypts a message from [seal]. Any failure (wrong key, tampered or malformed [enc] or
         * [ciphertext], different [info] or [aad]) throws [HpkeOpenException], and no plaintext is
         * returned. Throws [UnsupportedOperationException] if this platform has no X-Wing backend.
         */
        suspend fun open(privateKey: XWingPrivateKey, enc: ByteArray, info: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
            if (!XWing.isAvailable()) throw UnsupportedOperationException("X-Wing is not available on this platform")
            if (enc.size != ENC_SIZE) throw HpkeOpenException("HPKE enc must be $ENC_SIZE bytes, was ${enc.size}")
            if (ciphertext.size < TAG_SIZE) throw HpkeOpenException("HPKE ciphertext is shorter than the AEAD tag")

            val sharedSecret = try {
                XWing.decapsulate(privateKey, enc)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw HpkeOpenException("HPKE decapsulation failed", e)
            }
            val (key, nonce) = hpkeKeySchedule(suiteId, sharedSecret, info, 32)
            val plaintext = try {
                aes256GcmOpen(key, nonce, aad, ciphertext)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw HpkeOpenException("HPKE decryption failed", e)
            }
            return plaintext ?: throw HpkeOpenException("HPKE decryption failed")
        }
    }
}

/** The output of an HPKE seal: the encapsulated key and the AEAD ciphertext (with its tag). */
class HpkeSealed(val enc: ByteArray, val ciphertext: ByteArray)

/** An HPKE message could not be opened. Thrown for every failure; no plaintext is ever returned. */
class HpkeOpenException(message: String, cause: Throwable? = null) : Exception(message, cause)

private val hpkeV1 = "HPKE-v1".encodeToByteArray()

private suspend fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray =
    HMAC.SHA256.mac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)

private suspend fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
    require(length in 1..255 * 32)
    val out = ByteArray(length)
    var previous = ByteArray(0)
    var offset = 0
    var counter = 1
    while (offset < length) {
        previous = HMAC.SHA256.mac(prk, previous + info + byteArrayOf(counter.toByte()))
        val count = minOf(32, length - offset)
        previous.copyInto(out, offset, 0, count)
        offset += count
        counter++
    }
    return out
}

private suspend fun labeledExtract(suiteId: ByteArray, salt: ByteArray, label: String, ikm: ByteArray): ByteArray =
    hkdfExtract(salt, hpkeV1 + suiteId + label.encodeToByteArray() + ikm)

private suspend fun labeledExpand(suiteId: ByteArray, prk: ByteArray, label: String, info: ByteArray, length: Int): ByteArray =
    hkdfExpand(prk, byteArrayOf((length shr 8).toByte(), length.toByte()) + hpkeV1 + suiteId + label.encodeToByteArray() + info, length)

/**
 * RFC 9180 KeySchedule for mode_base with an HKDF-SHA256 KDF: returns (key, base_nonce). [suiteId] is
 * `"HPKE" ‖ kem_id ‖ kdf_id ‖ aead_id`; internal so tests can check other suites' published vectors.
 */
internal suspend fun hpkeKeySchedule(suiteId: ByteArray, sharedSecret: ByteArray, info: ByteArray, keySize: Int): Pair<ByteArray, ByteArray> {
    val empty = ByteArray(0)
    val pskIdHash = labeledExtract(suiteId, empty, "psk_id_hash", empty)
    val infoHash = labeledExtract(suiteId, empty, "info_hash", info)
    val context = byteArrayOf(0) + pskIdHash + infoHash
    val secret = labeledExtract(suiteId, sharedSecret, "secret", empty)
    val key = labeledExpand(suiteId, secret, "key", context, keySize)
    val baseNonce = labeledExpand(suiteId, secret, "base_nonce", context, 12)
    return key to baseNonce
}

internal fun hpkeSuiteId(kemId: Int, kdfId: Int, aeadId: Int): ByteArray = byteArrayOf(
    'H'.code.toByte(), 'P'.code.toByte(), 'K'.code.toByte(), 'E'.code.toByte(),
    (kemId shr 8).toByte(), kemId.toByte(), (kdfId shr 8).toByte(), kdfId.toByte(), (aeadId shr 8).toByte(), aeadId.toByte(),
)
