package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.*

/**
 * CNG-specific checks. Expected values were produced by the JVM (BouncyCastle) backend; the scalar A key
 * pair is also the one in RFC 6979 appendix A.2.5.
 *
 * Real Windows is what these are for: Wine's ncrypt.dll has no elliptic-curve support, so under Wine the
 * tests that have to derive a public key from a bare scalar fail.
 */
class CngTest {
    private val scalarA = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
    private val publicA = "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    private val scalarB = "2905e7f7863ab6965a31a4af435917c7692a46b13526a0706c2274cab2470adf"
    private val publicB = "03da2b891a6cd4886bd1ed76097587c6e6b1bfa47810ba9085addd6fe91bd38cdf"
    private val message = "ktcrypto windows".encodeToByteArray()

    /** encodePKCS8Private carries no public key, so CNG has to derive it. */
    @Test fun importingScalarWithoutPublicKeyYieldsPublicKey() = runTest {
        val pair = assertNotNull(Secp256r1KeyPair.fromPrivateKey(hex(scalarA)))
        assertEquals(publicA, pair.publicKey.encode().toHex())
        assertEquals(scalarA, pair.privateKey.encode().toHex())
    }

    /** CNG's raw secret is little-endian. The expected secret is not a palindrome, so order matters. */
    @Test fun ecdhSecretIsBigEndian() = runTest {
        val expected = hex("455bcd43eaea20ee9d816cd7fb51b6f4c084686a8053aca6877cd9b4b066fa40")
        assertFalse(expected.contentEquals(expected.reversedArray()))

        val a = Secp256r1PrivateKey.fromRaw(hex(scalarA))
        val b = Secp256r1PrivateKey.fromRaw(hex(scalarB))
        assertContentEquals(expected, Secp256r1.ECDH.sharedSecret(a, Secp256r1PublicKey.decode(hex(publicB))))
        assertContentEquals(expected, Secp256r1.ECDH.sharedSecret(b, Secp256r1PublicKey.decode(hex(publicA))))
    }

    /** Needs only bcrypt (public key import and verify), not the private-key operations. */
    @Test fun verifiesJvmSignature() = runTest {
        val key = Secp256r1PublicKey.decode(hex(publicA))
        val signature = hex(
            "29d1cea3cd40dfc9b6bb4b2e55c5591ac07f223676e5b45588df8ec0054d0c67" +
                "9c7d2226f8798807b5e83bf47972abc6d710fde770d00f77642addd501163bb6"
        )
        assertTrue(key.verify(message, signature))
        assertFalse(key.verify(message + 0, signature))
        assertFalse(key.verify(message, signature.copyOf().also { it[63] = (it[63] + 1).toByte() }))
        assertFalse(Secp256r1PublicKey.decode(hex(publicB)).verify(message, signature))
    }

    @Test fun signAndVerifyRoundTrip() = runTest {
        val pair = Secp256r1KeyPair.generate()
        val signature = pair.privateKey.sign(message)
        assertEquals(64, signature.size)
        assertTrue(pair.publicKey.verify(message, signature))

        // The generated scalar and public key belong together.
        val imported = assertNotNull(Secp256r1KeyPair.fromPrivateKey(pair.privateKey.encode()))
        assertContentEquals(pair.publicKey.encode(), imported.publicKey.encode())
    }

    /** bcrypt only: generated keys already carry their public points, so nothing is derived by ncrypt. */
    @Test fun generatedKeysSignVerifyAndAgree() = runTest {
        val a = Secp256r1KeyPair.generate()
        val b = Secp256r1KeyPair.generate()
        assertFalse(a.privateKey.encode().contentEquals(b.privateKey.encode()))

        // encode() -> decode() recovers Y through the common decompression, matching CNG's own Y.
        for (pair in listOf(a, b)) {
            val encoded = pair.publicKey.encode()
            assertEquals(33, encoded.size)
            assertContentEquals(pair.publicKey.internalKey, Secp256r1PublicKey.decode(encoded).internalKey)
        }

        val signature = a.privateKey.sign(message)
        assertEquals(64, signature.size)
        assertTrue(Secp256r1PublicKey.decode(a.publicKey.encode()).verify(message, signature))
        assertFalse(b.publicKey.verify(message, signature))

        val ab = Secp256r1.ECDH.sharedSecret(a.privateKey, Secp256r1PublicKey.decode(b.publicKey.encode()))
        val ba = Secp256r1.ECDH.sharedSecret(b.privateKey, Secp256r1PublicKey.decode(a.publicKey.encode()))
        assertEquals(32, ab.size)
        assertContentEquals(ab, ba)
    }

    /**
     * The fixed-vector ECDH byte order and signing checks with the public point supplied, so that they
     * exercise bcrypt even where ncrypt cannot derive it (Wine).
     */
    @Test fun knownKeyAgreesAndSignsWithSuppliedPublicPoint() = runTest {
        val a = Secp256r1PrivateKey.fromRaw(hex(scalarA))
        a.cachedPublicPoint = Secp256r1PublicKey.decode(hex(publicA)).internalKey

        val secret = Secp256r1.ECDH.sharedSecret(a, Secp256r1PublicKey.decode(hex(publicB)))
        assertEquals("455bcd43eaea20ee9d816cd7fb51b6f4c084686a8053aca6877cd9b4b066fa40", secret.toHex())
        assertTrue(Secp256r1PublicKey.decode(hex(publicA)).verify(message, a.sign(message)))
    }

    @Test fun decryptsJvmAes192Ciphertexts() = runTest {
        val key = AESSymmetricKey.decodeKey(ByteArray(24) { it.toByte() })
        val wire = hex("3dd58d174579064198c5baa313ddd8371e157fc8fd093bab1490bec3696a51ef41b3ebf9eac37bfba1f6547c")
        assertContentEquals(message, AES.GCM.decrypt(key, wire))

        val empty = hex("32b379664420e3e0664351b48b03aadfc9748d305ab723df15cee020")
        assertContentEquals(ByteArray(0), AES.GCM.decrypt(key, empty))
        val tampered = empty.copyOf().also { it[27] = (it[27] + 1).toByte() }
        assertFailsWith<IllegalArgumentException> { AES.GCM.decrypt(key, tampered) }
        assertFailsWith<IllegalArgumentException> { AES.GCM.decrypt(key, ByteArray(27)) }
    }

    @Test fun emptyClearTextRoundTrips() = runTest {
        for (bits in listOf(128, 256)) {
            val key = AES.generateKey(bits)
            val wire = AES.GCM.encrypt(key, ByteArray(0))
            assertEquals(28, wire.size)
            assertContentEquals(ByteArray(0), AES.GCM.decrypt(key, wire))
        }
    }

    /** Separate from the other key sizes: Wine does not implement AES-192-GCM. */
    @Test fun aes192RoundTrips() = runTest {
        val key = AES.generateKey(192)
        assertContentEquals(message, AES.GCM.decrypt(key, AES.GCM.encrypt(key, message)))
        assertContentEquals(ByteArray(0), AES.GCM.decrypt(key, AES.GCM.encrypt(key, ByteArray(0))))
    }

    @Test fun sha256AndRandom() = runTest {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", SHA256.digest(ByteArray(0)).toHex())
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", SHA256.digest("abc".encodeToByteArray()).toHex())
        assertEquals(0, RNG.randomBytes(0).size)
        assertFalse(RNG.randomBytes(32).contentEquals(RNG.randomBytes(32)))
    }
}
