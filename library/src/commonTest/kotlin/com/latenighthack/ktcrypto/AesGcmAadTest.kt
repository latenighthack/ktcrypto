package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails

/**
 * NIST / McGrew-Viega "The Galois/Counter Mode of Operation" test vectors. Encryption picks a random IV,
 * so each vector is checked by decrypting `iv ‖ ciphertext ‖ tag`, and by tampering with it.
 */
class AesGcmVectorTest {
    private class Vector(val key: String, val iv: String, val aad: String, val plain: String, val cipher: String, val tag: String) {
        val sealed get() = hex(iv + cipher + tag)
    }

    private val plain60 = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    private val aad20 = "feedfacedeadbeeffeedfacedeadbeefabaddad2"
    private val iv12 = "cafebabefacedbaddecaf888"
    private val key128 = "feffe9928665731c6d6a8f9467308308"

    private val vectors = mapOf(
        // Test Case 2: AES-128, empty AAD
        "tc2 aes128 empty aad" to Vector(
            "00000000000000000000000000000000", "000000000000000000000000", "",
            "00000000000000000000000000000000", "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf",
        ),
        // Test Case 14: AES-256, empty AAD
        "tc14 aes256 empty aad" to Vector(
            "0".repeat(64), "000000000000000000000000", "",
            "00000000000000000000000000000000", "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919",
        ),
        // Test Case 4: AES-128 with 20-byte AAD
        "tc4 aes128 aad" to Vector(
            key128, iv12, aad20, plain60,
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa05" +
                "1ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47",
        ),
        // Test Case 16: AES-256 with 20-byte AAD
        "tc16 aes256 aad" to Vector(
            key128 + key128, iv12, aad20, plain60,
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838" +
                "c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        ),
    )

    @Test fun decryptsVectors() = runTest {
        for ((name, v) in vectors) {
            val key = AESSymmetricKey.decodeKey(hex(v.key))
            assertEquals(v.plain, AES.GCM.decrypt(key, v.sealed, hex(v.aad)).toHex(), name)
        }
    }

    @Test fun vectorsWithAadRejectWrongOrMissingAad() = runTest {
        for ((name, v) in vectors) {
            if (v.aad.isEmpty()) continue
            val key = AESSymmetricKey.decodeKey(hex(v.key))
            assertFails("$name missing aad") { AES.GCM.decrypt(key, v.sealed, ByteArray(0)) }
            assertFails("$name missing aad (no-aad overload)") { AES.GCM.decrypt(key, v.sealed) }
            val flipped = hex(v.aad).also { it[0] = (it[0].toInt() xor 1).toByte() }
            assertFails("$name flipped aad") { AES.GCM.decrypt(key, v.sealed, flipped) }
        }
    }

    @Test fun emptyAadVectorsDecryptThroughBothOverloads() = runTest {
        for ((name, v) in vectors) {
            if (v.aad.isNotEmpty()) continue
            val key = AESSymmetricKey.decodeKey(hex(v.key))
            assertEquals(v.plain, AES.GCM.decrypt(key, v.sealed).toHex(), name)
        }
    }

    @Test fun vectorsRejectTamperedTag() = runTest {
        for ((name, v) in vectors) {
            val key = AESSymmetricKey.decodeKey(hex(v.key))
            val tampered = v.sealed.also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
            assertFails(name) { AES.GCM.decrypt(key, tampered, hex(v.aad)) }
        }
    }
}

class AesGcmAadTest {
    private val message = "attack at dawn".encodeToByteArray()
    private val aad = "context:v1".encodeToByteArray()

    @Test fun roundTripsWithAad() = runTest {
        for (bits in listOf(128, 256)) {
            val key = AES.generateKey(bits)
            val sealed = AES.GCM.encrypt(key, message, aad)
            assertEquals(12 + message.size + 16, sealed.size, "iv ‖ ct ‖ tag layout, $bits-bit key")
            assertContentEquals(message, AES.GCM.decrypt(key, sealed, aad))
        }
    }

    @Test fun aadIsNotPartOfTheOutput() = runTest {
        val key = AES.generateKey()
        val withAad = AES.GCM.encrypt(key, message, ByteArray(1000) { 9 })
        assertEquals(12 + message.size + 16, withAad.size)
    }

    @Test fun wrongAadFails() = runTest {
        val key = AES.generateKey()
        val sealed = AES.GCM.encrypt(key, message, aad)

        assertFails { AES.GCM.decrypt(key, sealed, "context:v2".encodeToByteArray()) }
        assertFails { AES.GCM.decrypt(key, sealed, aad + 0) }
        assertFails { AES.GCM.decrypt(key, sealed, aad.copyOf(aad.size - 1)) }
        assertFails { AES.GCM.decrypt(key, sealed, ByteArray(0)) }
        assertFails { AES.GCM.decrypt(key, sealed) }
    }

    @Test fun unexpectedAadOnUnauthenticatedCiphertextFails() = runTest {
        val key = AES.generateKey()
        val sealed = AES.GCM.encrypt(key, message)
        assertFails { AES.GCM.decrypt(key, sealed, aad) }
    }

    @Test fun tamperFails() = runTest {
        val key = AES.generateKey()
        val sealed = AES.GCM.encrypt(key, message, aad)

        for (index in listOf(0, 12, sealed.size - 17, sealed.size - 1)) {
            val tampered = sealed.copyOf().also { it[index] = (it[index].toInt() xor 0x80).toByte() }
            assertFails("byte $index") { AES.GCM.decrypt(key, tampered, aad) }
        }

        assertFails { AES.GCM.decrypt(AES.generateKey(), sealed, aad) }
    }

    @Test fun emptyMessageWithAad() = runTest {
        val key = AES.generateKey()
        val sealed = AES.GCM.encrypt(key, ByteArray(0), aad)
        assertEquals(28, sealed.size)
        assertEquals(0, AES.GCM.decrypt(key, sealed, aad).size)
        assertFails { AES.GCM.decrypt(key, sealed, "other".encodeToByteArray()) }
    }

    @Test fun emptyAadInteroperatesWithTheOverloadWithoutAad() = runTest {
        val key = AES.generateKey()

        val plainSealed = AES.GCM.encrypt(key, message)
        assertContentEquals(message, AES.GCM.decrypt(key, plainSealed))
        assertContentEquals(message, AES.GCM.decrypt(key, plainSealed, ByteArray(0)))

        val emptyAadSealed = AES.GCM.encrypt(key, message, ByteArray(0))
        assertEquals(plainSealed.size, emptyAadSealed.size)
        assertContentEquals(message, AES.GCM.decrypt(key, emptyAadSealed))
        assertContentEquals(message, AES.GCM.decrypt(key, emptyAadSealed, ByteArray(0)))
    }
}
