package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.*

class LinuxOperationsTest {
    // RFC 6979 A.2.5: P-256 with SHA-256, message "sample".
    private val rfcPrivate = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
    private val rfcX = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    private val rfcY = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    private val rfcSignature = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716" +
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"

    @Test fun verifiesPublishedSignatureAndDerivesPublishedPoint() = runTest {
        val pair = assertNotNull(Secp256r1KeyPair.fromPrivateKey(hex(rfcPrivate)))
        assertEquals("03$rfcX", pair.publicKey.encode().toHex())
        val publicKey = Secp256r1PublicKey.decode(hex("03$rfcX"))
        assertTrue(publicKey.verify("sample".encodeToByteArray(), hex(rfcSignature)))
        assertFalse(publicKey.verify("Sample".encodeToByteArray(), hex(rfcSignature)))
    }

    @Test fun decodeAcceptsOnlyCompressedPoints() = runTest {
        assertFailsWith<IllegalArgumentException> { Secp256r1PublicKey.decode(hex("04$rfcX$rfcY")) }
        // Hybrid form of the same point.
        assertFailsWith<IllegalArgumentException> { Secp256r1PublicKey.decode(hex("07$rfcX$rfcY")) }
    }

    @Test fun unusableKeyObjectsDoNotVerify() = runTest {
        assertFalse(Secp256r1PublicKey(ByteArray(33)).verify(ByteArray(1), hex(rfcSignature)))
        assertFalse(Secp256r1PublicKey(ByteArray(0)).verify(ByteArray(1), hex(rfcSignature)))
    }

    // Enough iterations that scalars, r and s with leading zero bytes are very likely to occur.
    @Test fun generatedKeysAndSignaturesKeepFixedWidths() = runTest {
        val message = ByteArray(0)
        repeat(1000) {
            val pair = Secp256r1KeyPair.generate()
            val scalar = pair.privateKey.encode()
            assertEquals(32, scalar.size)
            val publicKey = pair.publicKey.encode()
            assertEquals(33, publicKey.size)
            // The generated public key matches the one computed from the scalar.
            val rebuilt = assertNotNull(Secp256r1KeyPair.fromPrivateKey(scalar))
            assertContentEquals(publicKey, rebuilt.publicKey.encode())
            val signature = pair.privateKey.sign(message)
            assertEquals(64, signature.size)
            assertTrue(rebuilt.publicKey.verify(message, signature))
        }
    }

    @Test fun gcmAllKeySizesAndEmptyAndLargeInputs() = runTest {
        for (bits in listOf(128, 192, 256)) {
            val key = AES.generateKey(bits)
            for (size in listOf(0, 1, 16, 17, 1 shl 20)) {
                val clear = ByteArray(size) { it.toByte() }
                val sealed = AES.GCM.encrypt(key, clear)
                assertEquals(size + 28, sealed.size)
                assertContentEquals(clear, AES.GCM.decrypt(key, sealed))
            }
        }
        assertFailsWith<IllegalArgumentException> { AES.GCM.decrypt(AES.generateKey(), ByteArray(28)) }
    }

    @Test fun digestAndRandomEdges() = runTest {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", SHA256.digest(ByteArray(0)).toHex())
        assertEquals(0, RNG.randomBytes(0).size)
        val target = ByteArray(64)
        assertSame(target, RNG.randomBytes(target))
        assertFalse(target.all { it == 0.toByte() })
    }
}
