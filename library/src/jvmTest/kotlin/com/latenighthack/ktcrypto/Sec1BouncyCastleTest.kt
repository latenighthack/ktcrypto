package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.util.BigIntegers
import kotlin.random.Random
import kotlin.test.*

/** Compares common SEC1 decompression with BouncyCastle, which backs the JVM `decode`. */
class Sec1BouncyCastleTest {
    private val curve = ECNamedCurveTable.getParameterSpec("secp256r1").curve

    private fun reference(encoded: ByteArray): ByteArray? {
        val point = try {
            curve.decodePoint(encoded).normalize()
        } catch (e: IllegalArgumentException) {
            return null
        }
        return BigIntegers.asUnsignedByteArray(32, point.affineXCoord.toBigInteger()) +
            BigIntegers.asUnsignedByteArray(32, point.affineYCoord.toBigInteger())
    }

    @Test fun matchesOnRandomKeys() = runTest {
        repeat(500) {
            val encoded = Secp256r1KeyPair.generate().publicKey.encode()
            assertContentEquals(reference(encoded), decompressP256(encoded), encoded.toHex())
        }
    }

    @Test fun agreesOnArbitraryX() {
        val random = Random(33)
        var accepted = 0
        var rejected = 0
        repeat(4000) {
            val encoded = random.nextBytes(33)
            encoded[0] = (2 + it % 2).toByte()
            val expected = reference(encoded)
            if (expected == null) {
                rejected++
                assertFailsWith<IllegalArgumentException>(encoded.toHex()) { decompressP256(encoded) }
            } else {
                accepted++
                assertContentEquals(expected, decompressP256(encoded), encoded.toHex())
            }
        }
        assertTrue(accepted > 1000 && rejected > 1000)
    }
}
