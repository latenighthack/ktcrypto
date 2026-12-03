package com.latenighthack.ktcrypto

import com.latenighthack.ktcrypto.AgreementVectors.keys
import com.latenighthack.ktcrypto.AgreementVectors.messages
import com.latenighthack.ktcrypto.AgreementVectors.signatures
import kotlinx.coroutines.test.runTest
import kotlin.test.*

/** True where the backend is known not to offer AES-192 (Chrome's WebCrypto). */
internal expect val platformLacksAes192: Boolean

/**
 * Every platform must agree with the fixed vectors in [AgreementVectors].
 *
 * Tests are split by what they need, so that a backend gap (private-key operations, AES-192) shows up
 * only in the tests that depend on it.
 */
class AgreementTest {
    private suspend fun publicKey(index: Int) = Secp256r1PublicKey.decode(hex(keys[index].publicKey))

    @Test fun publicKeyEncodingsRoundTrip() = runTest {
        for (row in keys) {
            assertEquals(row.publicKey, Secp256r1PublicKey.decode(hex(row.publicKey)).encode().toHex(), row.name)
        }
    }

    @Test fun privateKeysEncodeToTheirScalar() = runTest {
        for (row in keys) {
            assertEquals(row.privateKey, Secp256r1PrivateKey.fromRaw(hex(row.privateKey)).encode().toHex(), row.name)
        }
    }

    @Test fun privateKeysYieldTheExpectedPublicKey() = runTest {
        for (row in keys) {
            val pair = assertNotNull(Secp256r1KeyPair.fromPrivateKey(hex(row.privateKey)), row.name)
            assertEquals(row.publicKey, pair.publicKey.encode().toHex(), row.name)
            assertEquals(row.privateKey, pair.privateKey.encode().toHex(), row.name)
        }
    }

    @Test fun ecdhSecretsMatchInBothDirections() = runTest {
        for (row in AgreementVectors.ecdh) {
            for ((mine, theirs) in listOf(row.a to row.b, row.b to row.a)) {
                val secret = Secp256r1.ECDH.sharedSecret(
                    Secp256r1PrivateKey.fromRaw(hex(keys[mine].privateKey)),
                    publicKey(theirs),
                )
                assertEquals(32, secret.size, "keys $mine, $theirs")
                assertEquals(row.secret, secret.toHex(), "keys $mine, $theirs")
            }
        }
        assertTrue(AgreementVectors.ecdh.any { it.secret.startsWith("00") })
    }

    @Test fun sha256DigestsMatch() = runTest {
        for (row in messages) assertEquals(row.sha256, SHA256.digest(row.message).toHex(), row.name)
    }

    @Test fun verifiesJvmSignatures() = runTest { verifiesSignaturesFrom("JVM") }

    @Test fun verifiesMacOsSignatures() = runTest { verifiesSignaturesFrom("macOS") }

    @Test fun verifiesLinuxSignatures() = runTest { verifiesSignaturesFrom("Linux") }

    @Test fun verifiesJsSignatures() = runTest { verifiesSignaturesFrom("JS") }

    @Test fun rejectsSignatureForAnotherMessage() = runTest {
        for (row in signatures) {
            val key = publicKey(row.key)
            for ((index, other) in messages.withIndex()) {
                if (index != row.message) assertFalse(key.verify(other.message, hex(row.signature)), describe(row))
            }
        }
    }

    @Test fun rejectsSignatureUnderAnotherKey() = runTest {
        for (row in signatures) {
            // For keys 0..3 the neighbor is sometimes the negated point (same X), which must fail too.
            val other = publicKey((row.key + 1) % keys.size)
            assertFalse(other.verify(messages[row.message].message, hex(row.signature)), describe(row))
        }
    }

    @Test fun rejectsSignatureWithOneBitFlipped() = runTest {
        for (row in signatures) {
            val key = publicKey(row.key)
            // One bit at each end of r and of s.
            for (position in listOf(0, 31, 32, 63)) {
                val flipped = hex(row.signature).also { it[position] = (it[position].toInt() xor 1).toByte() }
                assertFalse(key.verify(messages[row.message].message, flipped), "${describe(row)}, byte $position")
            }
        }
    }

    @Test fun decryptsJvmAes128Ciphertexts() = runTest { decrypts(AgreementVectors.aes128) }

    @Test fun decryptsJvmAes256Ciphertexts() = runTest { decrypts(AgreementVectors.aes256) }

    @Test fun decryptsJvmAes192Ciphertexts() = runTest {
        if (platformLacksAes192) {
            // Not a silent skip: if the platform starts supporting AES-192, this fails and the flag must change.
            val row = AgreementVectors.aes192.first()
            assertFails { AES.GCM.decrypt(AESSymmetricKey.decodeKey(hex(row.key)), hex(row.wire)) }
        } else {
            decrypts(AgreementVectors.aes192)
        }
    }

    private fun describe(row: SignatureVector) =
        "${row.origin} signature, key ${row.key}, ${messages[row.message].name} ${row.note}"

    private suspend fun verifiesSignaturesFrom(origin: String) {
        val rows = signatures.filter { it.origin == origin }
        assertTrue(rows.isNotEmpty(), origin)
        for (row in rows) {
            assertTrue(publicKey(row.key).verify(messages[row.message].message, hex(row.signature)), describe(row))
        }
    }

    private suspend fun decrypts(rows: List<AesVector>) {
        assertTrue(rows.isNotEmpty())
        for (row in rows) {
            val label = "AES-${row.key.length * 4}, ${row.plainText.size} bytes"
            val key = AESSymmetricKey.decodeKey(hex(row.key))
            assertContentEquals(row.plainText, AES.GCM.decrypt(key, hex(row.wire)), label)

            val tampered = hex(row.wire).also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
            assertFails(label) { AES.GCM.decrypt(key, tampered) }
        }
    }
}
