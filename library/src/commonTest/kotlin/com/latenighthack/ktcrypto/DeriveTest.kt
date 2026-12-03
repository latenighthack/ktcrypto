package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class DeriveTest {
    private val valid = hex("00".repeat(31) + "42")

    private suspend fun run(seq: ULong, outputs: List<ByteArray>): Pair<Pair<ByteArray, ULong>, Int> {
        var calls = 0
        val r = deriveScalar(ByteArray(32), seq) { outputs[calls++] }
        return Pair(r, calls)
    }

    @Test fun skipsNThenValid() = runTest {
        val (r, calls) = run(10uL, listOf(hex(N_HEX), valid))
        assertEquals(11uL, r.second)
        assertContentEquals(valid, r.first)
        assertEquals(2, calls)
    }

    @Test fun skipsZeroNPlusOneThenValid() = runTest {
        val (r, _) = run(10uL, listOf(ByteArray(32), hex(N_PLUS_1_HEX), valid))
        assertEquals(12uL, r.second)
    }

    @Test fun acceptsNMinusOneAndOne() = runTest {
        val a = run(7uL, listOf(hex(N_MINUS_1_HEX))).first
        assertEquals(7uL, a.second)
        assertEquals(N_MINUS_1_HEX, a.first.toHex())
        val b = run(7uL, listOf(ONE)).first
        assertEquals(7uL, b.second)
        assertContentEquals(ONE, b.first)
    }

    @Test fun throwsAtMaxWithoutWrapping() = runTest {
        val seen = mutableListOf<ByteArray>()
        assertFailsWith<IllegalStateException> {
            deriveScalar(ByteArray(32), ULong.MAX_VALUE) { seen.add(it.copyOf()); ByteArray(32) }
        }
        assertEquals(1, seen.size)
        assertContentEquals(ByteArray(8) { 0xFF.toByte() }, seen[0].copyOfRange(32, 40))

        seen.clear()
        assertFailsWith<IllegalStateException> {
            deriveScalar(ByteArray(32), ULong.MAX_VALUE - 1uL) { seen.add(it.copyOf()); ByteArray(32) }
        }
        assertEquals(2, seen.size)
    }

    @Test fun digestInputIsRootThenSeqBigEndian() = runTest {
        val root = ByteArray(32) { (it + 1).toByte() }
        var input: ByteArray? = null
        deriveScalar(root, 0x0102030405060708uL) { input = it.copyOf(); valid }
        assertContentEquals(root + hex("0102030405060708"), input)
    }

    private class Vec(val root: String, val seq: ULong, val pub: String, val priv: String, val used: ULong)

    private val vectors = listOf(
        Vec(
            "0000000000000000000000000000000000000000000000000000000000000001", 0uL,
            "03da2b891a6cd4886bd1ed76097587c6e6b1bfa47810ba9085addd6fe91bd38cdf",
            "2905e7f7863ab6965a31a4af435917c7692a46b13526a0706c2274cab2470adf", 0uL,
        ),
        Vec(
            N_MINUS_1_HEX, 1uL,
            "0395d246044c5d632e1c5c0ed24b96a28319679c4df3a7d2b62fafa2bce0af8735",
            "ae8c5dbd1c01f5b2fa9e78c4b21cae9103332716514adb65f24956cdc597d829", 1uL,
        ),
        Vec(
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", 0xFFFFFFFFFFFFFFFEuL,
            "02d09110c640bd81b995bf2b69d8970df3346a43aae60a99b42291f006f67a47d1",
            "a6c918bb2a86d2d143db4328bd550f414911bed77bef5033ac8e7b8a8d888cb2", 0xFFFFFFFFFFFFFFFEuL,
        ),
    )

    @Test fun fixedVectorsWithRealSha256() = runTest {
        for (v in vectors) {
            val root = assertNotNullKey(Secp256r1KeyPair.fromPrivateKey(hex(v.root)))
            val (kp, used) = root.derive(v.seq)
            assertEquals(v.used, used, "usedSeq for ${v.root}/${v.seq}")
            assertEquals(v.priv, kp.privateKey.encode().toHex(), "priv for ${v.root}/${v.seq}")
            assertEquals(v.pub, kp.publicKey.encode().toHex(), "pub for ${v.root}/${v.seq}")
        }
    }

    private fun assertNotNullKey(k: Secp256r1KeyPair?): Secp256r1KeyPair = k ?: throw AssertionError("root key rejected")
}
