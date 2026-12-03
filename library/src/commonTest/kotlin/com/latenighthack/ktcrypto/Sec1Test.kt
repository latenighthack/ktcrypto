package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.*

private const val P_HEX = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
private const val B_HEX = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"

class Sec1Test {
    // Reference arithmetic, deliberately independent of the code under test: big-endian bytes,
    // addition with conditional subtraction, and double-and-add multiplication.
    private val p = hex(P_HEX)

    private fun compare(a: ByteArray, b: ByteArray): Int {
        for (i in a.indices) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return 0
    }

    private fun addMod(a: ByteArray, b: ByteArray): ByteArray {
        val sum = IntArray(33)
        var carry = 0
        for (i in 31 downTo 0) {
            val t = (a[i].toInt() and 0xFF) + (b[i].toInt() and 0xFF) + carry
            sum[i + 1] = t and 0xFF
            carry = t shr 8
        }
        sum[0] = carry
        val low = ByteArray(32) { sum[it + 1].toByte() }
        if (carry == 0 && compare(low, p) < 0) return low
        var borrow = 0
        for (i in 31 downTo 0) {
            val t = (low[i].toInt() and 0xFF) - (p[i].toInt() and 0xFF) - borrow
            low[i] = t.toByte()
            borrow = if (t < 0) 1 else 0
        }
        return low
    }

    private fun mulMod(a: ByteArray, b: ByteArray): ByteArray {
        var r = ByteArray(32)
        for (bit in 0 until 256) {
            r = addMod(r, r)
            if ((b[bit / 8].toInt() shr (7 - bit % 8)) and 1 == 1) r = addMod(r, a)
        }
        return r
    }

    private fun assertOnCurve(xy: ByteArray) {
        val x = xy.copyOfRange(0, 32)
        val y = xy.copyOfRange(32, 64)
        assertTrue(compare(x, p) < 0 && compare(y, p) < 0, "coordinates not reduced")
        val x3 = mulMod(mulMod(x, x), x)
        // -3x = (p - 3) * x
        val minus3 = p.copyOf().also { it[31] = 0xFC.toByte() }
        val rhs = addMod(addMod(x3, mulMod(minus3, x)), hex(B_HEX))
        assertContentEquals(rhs, mulMod(y, y), "not on curve: ${xy.toHex()}")
    }

    private fun check(compressed: String, y: String) {
        val xy = decompressP256(hex(compressed))
        assertEquals(compressed.lowercase().substring(2) + y.lowercase(), xy.toHex())
        assertEquals(compressed.lowercase(), compressP256(xy).toHex())
        assertOnCurve(xy)
    }

    @Test fun generator() {
        val x = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
        check("03$x", "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
        // -G has the same x and the other root, p - y.
        check("02$x", "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a")
    }

    @Test fun fixedPublicKeys() {
        check(
            "03da2b891a6cd4886bd1ed76097587c6e6b1bfa47810ba9085addd6fe91bd38cdf",
            "bb769093a850236a77c38e979fc10cb75f0689a3b10b0ff37dc0cb83b380d9cb",
        )
        check(
            "0395d246044c5d632e1c5c0ed24b96a28319679c4df3a7d2b62fafa2bce0af8735",
            "072bc58bc4117c42b9d063bbe6ffcccdbe3c40570933dc57b27362bba19b8277",
        )
        check(
            "02d09110c640bd81b995bf2b69d8970df3346a43aae60a99b42291f006f67a47d1",
            "5c75408595bd3d829d476a23cac95c1d339cd0672aca3fe41ffc7f5e4d084432",
        )
        // x = 0 is on the curve (y = sqrt(b)).
        check("02" + "00".repeat(32), "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4")
    }

    @Test fun randomKeysRoundTrip() = runTest {
        repeat(100) {
            val encoded = Secp256r1KeyPair.generate().publicKey.encode()
            assertEquals(33, encoded.size)
            val xy = decompressP256(encoded)
            assertContentEquals(encoded, compressP256(xy), encoded.toHex())
            assertContentEquals(encoded.copyOfRange(1, 33), xy.copyOfRange(0, 32))
            assertOnCurve(xy)
        }
    }

    @Test fun multiplyMatchesReference() {
        val pMinus = { k: Int -> p.copyOf().also { it[31] = (0xFF - k).toByte() } }
        val random = Random(256)
        // Edge values (all below p) stress the carries and the final reduction.
        val values = listOf(
            ByteArray(32), ONE, pMinus(1), pMinus(2), hex(B_HEX), hex(N_HEX),
            hex("00000000" + "ff".repeat(28)),
            hex("fffffffe" + "ff".repeat(28)),
            hex("ffffffff" + "00".repeat(28)),
        ) + List(40) {
            // Words drawn mostly from 0 and 2^32-1 reach the extremes of the fast reduction.
            val v = ByteArray(32)
            for (w in 0 until 8) {
                val word = when (random.nextInt(3)) {
                    0 -> ByteArray(4)
                    1 -> ByteArray(4) { 0xFF.toByte() }
                    else -> random.nextBytes(4)
                }
                word.copyInto(v, w * 4)
            }
            if (compare(v, p) >= 0) v[0] = 0x7F
            v
        }
        for (a in values) {
            for (b in values) {
                val actual = p256Multiply(p256FieldFromBytes(a), p256FieldFromBytes(b))
                assertContentEquals(
                    p256FieldFromBytes(mulMod(a, b)), actual, "${a.toHex()} * ${b.toHex()}",
                )
            }
        }
    }

    private fun assertRejected(name: String, encoded: ByteArray) {
        assertFailsWith<IllegalArgumentException>(name) { decompressP256(encoded) }
    }

    @Test fun rejectsBadPrefixes() {
        val g = hex("036B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296")
        for (prefix in listOf(0x00, 0x01, 0x04, 0x05, 0x82, 0x83, 0xFF)) {
            assertRejected("prefix $prefix", g.copyOf().also { it[0] = prefix.toByte() })
        }
    }

    @Test fun rejectsWrongLengths() {
        for (size in listOf(0, 32, 34, 65)) {
            assertRejected("length $size", ByteArray(size).also { if (size > 0) it[0] = 2 })
        }
        for (size in listOf(0, 32, 33, 63, 65)) {
            assertFailsWith<IllegalArgumentException>("compress $size") { compressP256(ByteArray(size)) }
        }
    }

    @Test fun rejectsXOutOfRange() {
        // p and p + 5 reduce to 0 and 5, which are valid x coordinates, so only the range check rejects them.
        val pPlus5 = "ffffffff00000001000000000000000000000001000000000000000000000004"
        for (x in listOf(P_HEX, pPlus5, "ff".repeat(32))) {
            assertRejected("02 $x", hex("02$x"))
            assertRejected("03 $x", hex("03$x"))
        }
    }

    @Test fun rejectsXWithoutSquareRoot() {
        // For x in 1..4, x^3 - 3x + b is not a quadratic residue (x = 0 and x = 5 are on the curve).
        for (x in 1..4) {
            for (prefix in 2..3) {
                assertRejected("x=$x", ByteArray(33).also { it[0] = prefix.toByte(); it[32] = x.toByte() })
            }
        }
    }
}
