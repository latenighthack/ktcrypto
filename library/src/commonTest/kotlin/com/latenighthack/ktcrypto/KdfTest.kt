package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

private fun ascii(s: String) = s.encodeToByteArray()
private fun repeat(byte: Int, count: Int) = ByteArray(count) { byte.toByte() }
private fun range(from: Int, until: Int) = ByteArray(until - from) { (from + it).toByte() }

/** RFC 5869 appendix A, SHA-256 cases 1-3. */
class HkdfRfc5869Test {
    @Test fun case1Basic() = runTest {
        val okm = HKDF.SHA256.derive(
            ikm = repeat(0x0b, 22),
            salt = range(0x00, 0x0d),
            info = range(0xf0, 0xfa),
            length = 42,
        )
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            okm.toHex(),
        )
    }

    @Test fun case2LongInputs() = runTest {
        val okm = HKDF.SHA256.derive(
            ikm = range(0x00, 0x50),
            salt = range(0x60, 0xb0),
            info = range(0xb0, 0x100),
            length = 82,
        )
        assertEquals(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09" +
                "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
            okm.toHex(),
        )
    }

    @Test fun case3EmptySaltAndInfo() = runTest {
        val okm = HKDF.SHA256.derive(ikm = repeat(0x0b, 22), salt = ByteArray(0), info = ByteArray(0), length = 42)
        assertEquals(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            okm.toHex(),
        )
    }

    @Test fun emptySaltEqualsZeroSalt() = runTest {
        val ikm = repeat(0x0b, 22)
        assertEquals(
            HKDF.SHA256.derive(ikm, ByteArray(0), ascii("i"), 64).toHex(),
            HKDF.SHA256.derive(ikm, ByteArray(32), ascii("i"), 64).toHex(),
        )
    }

    @Test fun lengthBounds() = runTest {
        val ikm = repeat(1, 32)
        assertEquals(0, HKDF.SHA256.derive(ikm, ByteArray(0), ByteArray(0), 0).size)
        assertEquals(1, HKDF.SHA256.derive(ikm, ByteArray(0), ByteArray(0), 1).size)
        assertEquals(255 * 32, HKDF.SHA256.derive(ikm, ByteArray(0), ByteArray(0), 255 * 32).size)
        assertFailsWith<IllegalArgumentException> { HKDF.SHA256.derive(ikm, ByteArray(0), ByteArray(0), 255 * 32 + 1) }
        assertFailsWith<IllegalArgumentException> { HKDF.SHA256.derive(ikm, ByteArray(0), ByteArray(0), -1) }
    }

    @Test fun shorterOutputIsPrefixOfLonger() = runTest {
        val ikm = repeat(7, 32)
        val long = HKDF.SHA256.derive(ikm, ascii("salt"), ascii("info"), 100)
        val short = HKDF.SHA256.derive(ikm, ascii("salt"), ascii("info"), 33)
        assertEquals(long.copyOf(33).toHex(), short.toHex())
    }
}

/** RFC 4231 HMAC-SHA-256 test cases (1-4, 6, 7). */
class HmacRfc4231Test {
    @Test fun case1() = runTest {
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            HMAC.SHA256.mac(repeat(0x0b, 20), ascii("Hi There")).toHex(),
        )
    }

    @Test fun case2() = runTest {
        assertEquals(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            HMAC.SHA256.mac(ascii("Jefe"), ascii("what do ya want for nothing?")).toHex(),
        )
    }

    @Test fun case3() = runTest {
        assertEquals(
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            HMAC.SHA256.mac(repeat(0xaa, 20), repeat(0xdd, 50)).toHex(),
        )
    }

    @Test fun case4() = runTest {
        assertEquals(
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            HMAC.SHA256.mac(range(0x01, 0x1a), repeat(0xcd, 50)).toHex(),
        )
    }

    @Test fun case6KeyLargerThanBlock() = runTest {
        assertEquals(
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            HMAC.SHA256.mac(repeat(0xaa, 131), ascii("Test Using Larger Than Block-Size Key - Hash Key First")).toHex(),
        )
    }

    @Test fun case7KeyAndDataLargerThanBlock() = runTest {
        assertEquals(
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            HMAC.SHA256.mac(
                repeat(0xaa, 131),
                ascii(
                    "This is a test using a larger than block-size key and a larger than block-size data. " +
                        "The key needs to be hashed before being used by the HMAC algorithm.",
                ),
            ).toHex(),
        )
    }

    @Test fun emptyKeyEqualsZeroKey() = runTest {
        // HMAC zero-pads the key, so an empty key and a single zero byte are the same key.
        // Reference value: HMAC-SHA256(key = "", "x") (Python hmac).
        val expected = "4cbc96099a6467ce002461f10549b4898265ebe6188b45efacc44293516e62c4"
        assertEquals(expected, HMAC.SHA256.mac(ByteArray(0), ascii("x")).toHex())
        assertEquals(expected, HMAC.SHA256.mac(ByteArray(1), ascii("x")).toHex())
    }
}

/** The SHA-256-based HMAC/HKDF used on Linux and Windows must agree with every platform's primitive. */
class GenericHmacHkdfTest {
    @Test fun hmacFromDigestMatchesRfc4231() = runTest {
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            hmacSha256FromDigest(repeat(0x0b, 20), ascii("Hi There")).toHex(),
        )
        assertEquals(
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            hmacSha256FromDigest(repeat(0xaa, 131), ascii("Test Using Larger Than Block-Size Key - Hash Key First")).toHex(),
        )
        assertEquals(
            "4cbc96099a6467ce002461f10549b4898265ebe6188b45efacc44293516e62c4",
            hmacSha256FromDigest(ByteArray(0), ascii("x")).toHex(),
        )
    }

    @Test fun hkdfFromDigestMatchesPlatform() = runTest {
        for ((salt, info, length) in listOf(
            Triple(range(0, 13), range(0xf0, 0xfa), 42),
            Triple(ByteArray(0), ByteArray(0), 42),
            Triple(range(0x60, 0xb0), range(0xb0, 0x100), 82),
            Triple(ByteArray(0), ascii("x"), 255 * 32),
        )) {
            val ikm = repeat(0x0b, 22)
            assertEquals(
                HKDF.SHA256.derive(ikm, salt, info, length).toHex(),
                hkdfSha256FromMac(ikm, salt, info, length, ::hmacSha256FromDigest).toHex(),
            )
        }
    }
}
