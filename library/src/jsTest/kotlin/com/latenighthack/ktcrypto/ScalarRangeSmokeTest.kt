package com.latenighthack.ktcrypto

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.promise
import kotlin.js.Promise
import kotlin.test.*

private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
private fun ByteArray.toHex() = joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

private const val N = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
private const val N_MINUS_1 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"

class ScalarRangeSmokeTest {
    @Test fun scalarRange() {
        assertFalse(isValidP256Scalar(ByteArray(32)))
        assertFalse(isValidP256Scalar(ByteArray(31) { 1 }))
        assertFalse(isValidP256Scalar(ByteArray(33).also { it[32] = 1 }))
        assertTrue(isValidP256Scalar(ByteArray(32).also { it[31] = 1 }))
        assertTrue(isValidP256Scalar(hex(N_MINUS_1)))
        assertFalse(isValidP256Scalar(hex(N)))
        assertFalse(isValidP256Scalar(ByteArray(32) { 0xFF.toByte() }))
    }

    @Test fun deriveScalarSkipsInvalidAndNeverWraps(): Promise<Unit> = CoroutineScope(Dispatchers.Default).promise {
        val seen = mutableListOf<ULong>()
        val (scalar, s) = deriveScalar(ByteArray(32), 5uL) { buf ->
            seen.add(buf.takeLast(8).fold(0uL) { a, b -> (a shl 8) or (b.toULong() and 0xFFuL) })
            if (seen.size < 3) ByteArray(32) else hex(N_MINUS_1)
        }
        assertEquals(7uL, s)
        assertEquals(listOf(5uL, 6uL, 7uL), seen)
        assertEquals(N_MINUS_1, scalar.toHex())

        var calls = 0
        assertFailsWith<IllegalStateException> {
            deriveScalar(ByteArray(32), ULong.MAX_VALUE - 1uL) { calls++; ByteArray(32) }
        }
        assertEquals(2, calls)
    }

    @Test fun deriveIsDeterministicAndMatchesLegacy(): Promise<Unit> = CoroutineScope(Dispatchers.Default).promise {
        val root = Secp256r1KeyPair.fromPrivateKey(ByteArray(32).also { it[31] = 1 })!!
        val (a, sa) = root.derive(0uL)
        val (b, sb) = root.derive(0uL)
        assertEquals(sa, sb)
        assertContentEquals(a.privateKey.encode(), b.privateKey.encode())
        // legacy v0.0.9: SHA256(root || 0 as 8 BE bytes)
        val expected = SHA256.digest(ByteArray(32).also { it[31] = 1 } + ByteArray(8))
        assertEquals(0uL, sa)
        assertEquals(expected.toHex(), a.privateKey.encode().toHex())
    }

    @Test fun fromPrivateKeyAndFromRawRanges(): Promise<Unit> = CoroutineScope(Dispatchers.Default).promise {
        assertNull(Secp256r1KeyPair.fromPrivateKey(ByteArray(32)))
        assertNull(Secp256r1KeyPair.fromPrivateKey(hex(N)))
        assertNull(Secp256r1KeyPair.fromPrivateKey(ByteArray(31) { 1 }))
        assertNull(Secp256r1KeyPair.fromPrivateKey(ByteArray(33) { 1 }))
        val max = Secp256r1KeyPair.fromPrivateKey(hex(N_MINUS_1))
        assertNotNull(max)
        assertEquals(N_MINUS_1, max.privateKey.encode().toHex())
        assertFailsWith<IllegalArgumentException> { Secp256r1PrivateKey.fromRaw(ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { Secp256r1PrivateKey.fromRaw(hex(N)) }
        assertFailsWith<IllegalArgumentException> { Secp256r1PrivateKey.fromRaw(ByteArray(16) { 1 }) }
        assertEquals(N_MINUS_1, Secp256r1PrivateKey.fromRaw(hex(N_MINUS_1)).encode().toHex())
    }

    @Test fun verifyRejectsMalformedSignatures(): Promise<Unit> = CoroutineScope(Dispatchers.Default).promise {
        val kp = Secp256r1KeyPair.fromPrivateKey(ByteArray(32).also { it[31] = 3 })!!
        val msg = "m".encodeToByteArray()
        val sig = kp.privateKey.sign(msg)
        assertEquals(64, sig.size)
        assertTrue(kp.publicKey.verify(msg, sig))
        assertFalse(kp.publicKey.verify(msg, sig.copyOf(63)))
        assertFalse(kp.publicKey.verify(msg, sig + 0))
        assertFalse(kp.publicKey.verify(msg, ByteArray(0)))
        assertFalse(kp.publicKey.verify(msg, ByteArray(64)))
        assertFalse(kp.publicKey.verify(msg, hex(N) + sig.copyOfRange(32, 64)))
        assertFalse(kp.publicKey.verify(msg, sig.copyOfRange(0, 32) + hex(N)))
        assertFalse(kp.publicKey.verify(msg, ByteArray(64) { 0xFF.toByte() }))
    }
}
