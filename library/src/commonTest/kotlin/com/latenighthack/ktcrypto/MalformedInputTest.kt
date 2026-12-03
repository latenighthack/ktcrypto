package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.*

/** Malformed input must surface as exceptions / false / null on every platform, never crash the process. */
class MalformedInputTest {
    @Test fun decodeRejectsBadPoints() = runTest {
        val offCurve = ByteArray(33).also { it[0] = 0x02; it[32] = 1 } // x = 1 is not on the curve
        val bad = listOf(
            "off-curve" to offCurve,
            "32 bytes" to ByteArray(32) { 2 },
            "34 bytes" to ByteArray(34) { 2 },
            "empty" to ByteArray(0),
            "prefix 0" to ByteArray(33),
            "prefix 5" to ByteArray(33).also { it[0] = 5; it[32] = 1 },
        )
        for ((name, b) in bad) {
            assertFailsWith<IllegalArgumentException>(name) { Secp256r1PublicKey.decode(b) }
        }
    }

    @Test fun verifyReturnsFalseForBadSignatures() = runTest {
        val kp = assertNotNull(Secp256r1KeyPair.fromPrivateKey(ByteArray(32).also { it[31] = 3 }))
        val msg = "m".encodeToByteArray()
        val sig = kp.privateKey.sign(msg)
        assertEquals(64, sig.size)
        assertTrue(kp.publicKey.verify(msg, sig))

        val n = hex(N_HEX)
        val r = sig.copyOfRange(0, 32)
        val s = sig.copyOfRange(32, 64)
        val bad = listOf(
            "empty" to ByteArray(0),
            "63" to sig.copyOf(63),
            "65" to sig + 0,
            "r=0" to ByteArray(32) + s,
            "s=0" to r + ByteArray(32),
            "r=n" to n + s,
            "s=n" to r + n,
            "all zero" to ByteArray(64),
            "all FF" to ByteArray(64) { 0xFF.toByte() },
        )
        for ((name, b) in bad) assertFalse(kp.publicKey.verify(msg, b), name)
    }

    @Test fun validOperationsSucceed() = runTest {
        val a = Secp256r1KeyPair.generate()
        val b = Secp256r1KeyPair.generate()
        assertEquals(64, a.privateKey.sign(byteArrayOf(1)).size)
        assertEquals(32, Secp256r1.ECDH.sharedSecret(a.privateKey, b.publicKey).size)
        val key = AES.generateKey()
        val ct = AES.GCM.encrypt(key, byteArrayOf(1, 2, 3))
        assertEquals(12 + 3 + 16, ct.size)
    }

    @Test fun aesDecodeKeyLengths() = runTest {
        for (size in listOf(0, 15, 17, 33)) {
            assertFailsWith<IllegalArgumentException>("size $size") { AESSymmetricKey.decodeKey(ByteArray(size)) }
        }
        // 24 (AES-192) is accepted by the length check but Chrome's WebCrypto no longer imports AES-192 keys, so it is not exercised here.
        for (size in listOf(16, 32)) AESSymmetricKey.decodeKey(ByteArray(size))
    }

    @Test fun aesDecryptFailures() = runTest {
        val key = AES.generateKey()
        assertFails { AES.GCM.decrypt(key, ByteArray(0)) }
        assertFails { AES.GCM.decrypt(key, ByteArray(27)) }

        val ct = AES.GCM.encrypt(key, "attack at dawn".encodeToByteArray())
        val tampered = ct.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        assertFails { AES.GCM.decrypt(key, tampered) }
        assertFails { AES.GCM.decrypt(AES.generateKey(), ct) }
    }
}
