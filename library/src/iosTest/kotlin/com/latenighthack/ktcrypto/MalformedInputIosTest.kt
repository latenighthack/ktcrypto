package com.latenighthack.ktcrypto

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Malformed input must surface as Kotlin exceptions / false / null, never terminate the process. */
class MalformedInputIosTest {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private val n = hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")
    private val nMinus1 = hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550")
    private val one = ByteArray(32).also { it[31] = 1 }

    @Test
    fun decodeRejectsMalformedCompressedKeys() = runBlocking {
        // x = 1 is not on the curve (x^3-3x+b is a quadratic non-residue mod p)
        val offCurve = ByteArray(33).also { it[0] = 0x02; it[32] = 1 }
        val badPoints = listOf(
            offCurve,
            ByteArray(32) { 2 },
            ByteArray(34) { 2 },
            ByteArray(0),
            ByteArray(33), // prefix 0x00
        )
        for (bad in badPoints) {
            assertFailsWith<IllegalArgumentException>("size ${bad.size}") { Secp256r1PublicKey.decode(bad) }
        }
        Unit
    }

    @Test
    fun verifyReturnsFalseForBadSignatures() = runBlocking {
        val pair = Secp256r1KeyPair.generate()
        val msg = "hello".encodeToByteArray()
        val sig = pair.privateKey.sign(msg)
        assertEquals(64, sig.size)
        assertTrue(pair.publicKey.verify(msg, sig))

        assertFalse(pair.publicKey.verify(msg, sig.copyOf(63)))
        assertFalse(pair.publicKey.verify(msg, sig + byteArrayOf(0)))
        assertFalse(pair.publicKey.verify(msg, ByteArray(64)))
        assertFalse(pair.publicKey.verify(msg, ByteArray(64) { 0xFF.toByte() }))
        assertFalse(pair.publicKey.verify(msg, ByteArray(0)))
    }

    @Test
    fun invalidPrivateScalarsAreRejected() = runBlocking {
        val bad = listOf(
            ByteArray(32),
            n,
            ByteArray(32) { 0xFF.toByte() },
            ByteArray(31) { 1 },
            ByteArray(33) { 1 },
            ByteArray(0),
        )
        for (raw in bad) {
            assertNull(Secp256r1KeyPair.fromPrivateKey(raw), "fromPrivateKey size ${raw.size}")
            assertFailsWith<IllegalArgumentException>("fromRaw size ${raw.size}") {
                Secp256r1PrivateKey.fromRaw(raw)
            }
        }
        Unit
    }

    @Test
    fun boundaryScalarsAreAccepted() = runBlocking {
        for (raw in listOf(one, nMinus1)) {
            val pair = assertNotNull(Secp256r1KeyPair.fromPrivateKey(raw))
            assertTrue(raw.contentEquals(pair.privateKey.encode()))
            assertTrue(raw.contentEquals(Secp256r1PrivateKey.fromRaw(raw).encode()))
            val msg = byteArrayOf(1, 2, 3)
            assertTrue(pair.publicKey.verify(msg, pair.privateKey.sign(msg)))
        }
    }

    @Test
    fun aesRejectsBadKeyAndCiphertext() = runBlocking {
        assertFailsWith<IllegalArgumentException> { AESSymmetricKey.decodeKey(ByteArray(15)) }
        assertFailsWith<IllegalArgumentException> { AESSymmetricKey.decodeKey(ByteArray(0)) }
        for (size in listOf(16, 24, 32)) AESSymmetricKey.decodeKey(ByteArray(size))

        val key = AES.generateKey()
        assertFailsWith<IllegalArgumentException> { AES.GCM.decrypt(key, ByteArray(27)) }
        assertFailsWith<IllegalArgumentException> { AES.GCM.decrypt(key, ByteArray(0)) }

        val ct = AES.GCM.encrypt(key, "attack at dawn".encodeToByteArray())
        ct[ct.size - 1] = (ct[ct.size - 1] + 1).toByte()
        assertFailsWith<IllegalArgumentException> { AES.GCM.decrypt(key, ct) }

        // wrong key
        val ct2 = AES.GCM.encrypt(key, byteArrayOf(1))
        assertFailsWith<IllegalArgumentException> { AES.GCM.decrypt(AES.generateKey(), ct2) }
        Unit
    }
}
