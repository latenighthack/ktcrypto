package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.*

class ScalarRangeTest {
    private val invalid: List<Pair<String, ByteArray>> = listOf(
        "zero" to ByteArray(32),
        "n" to hex(N_HEX),
        "n+1" to hex(N_PLUS_1_HEX),
        "2^256-1" to ByteArray(32) { 0xFF.toByte() },
        "31 bytes" to ByteArray(31) { 1 },
        "33 bytes" to ByteArray(33) { 1 },
        "empty" to ByteArray(0),
    )

    @Test fun isValidBoundaries() {
        for ((name, b) in invalid) assertFalse(isValidP256Scalar(b), name)
        assertTrue(isValidP256Scalar(ONE))
        assertTrue(isValidP256Scalar(hex(N_MINUS_1_HEX)))
    }

    @Test fun fromPrivateKeyRejectsInvalid() = runTest {
        for ((name, b) in invalid) assertNull(Secp256r1KeyPair.fromPrivateKey(b), name)
    }

    @Test fun fromRawRejectsInvalid() = runTest {
        for ((name, b) in invalid) {
            assertFailsWith<IllegalArgumentException>(name) { Secp256r1PrivateKey.fromRaw(b) }
        }
    }

    @Test fun boundaryScalarsAccepted() = runTest {
        for (raw in listOf(ONE, hex(N_MINUS_1_HEX))) {
            val kp = assertNotNull(Secp256r1KeyPair.fromPrivateKey(raw))
            assertContentEquals(raw, kp.privateKey.encode())
            assertContentEquals(raw, Secp256r1PrivateKey.fromRaw(raw).encode())
        }
    }
}
