package com.latenighthack.ktcrypto

import kotlin.test.*

class SignatureEncodingTest {
    private fun raw(r: String, s: String) = hex(r.padStart(64, '0')) + hex(s.padStart(64, '0'))

    private fun check(raw: ByteArray, der: String) {
        assertEquals(der, rawToDerSignature(raw).toHex())
        assertContentEquals(raw, derToRawSignature(hex(der)))
    }

    @Test fun highBitGetsZeroPrefix() {
        val high = "80" + "11".repeat(31)
        check(raw(high, high), "3046" + "022100$high" + "022100$high")
    }

    @Test fun noPrefixWithoutHighBit() {
        val v = "7f" + "22".repeat(31)
        check(raw(v, v), "3044" + "0220$v" + "0220$v")
    }

    @Test fun leadingZerosAreStripped() {
        check(raw("01", "7f"), "3006" + "020101" + "02017f")
        // After stripping, the high bit is set again, so one zero byte stays.
        check(raw("80", "00ff00"), "3009" + "02020080" + "020300ff00")
    }

    @Test fun zeroValues() {
        check(ByteArray(64), "3006" + "020100" + "020100")
        check(raw("00", "01"), "3006" + "020100" + "020101")
        check(raw("01", "00"), "3006" + "020101" + "020100")
    }

    @Test fun allOnes() {
        val ff = "ff".repeat(32)
        check(raw(ff, ff), "3046" + "022100$ff" + "022100$ff")
    }

    @Test fun roundTripEveryLeadingZeroCountAndTopByte() {
        for (zeros in 0..32) {
            for (top in listOf(0x01, 0x7f, 0x80, 0xff)) {
                val value = ByteArray(32) { if (it < zeros) 0 else if (it == zeros) top.toByte() else it.toByte() }
                val other = value.reversedArray()
                val raw = value + other
                assertContentEquals(raw, derToRawSignature(rawToDerSignature(raw)), "zeros=$zeros top=$top")
            }
        }
    }

    @Test fun rejectsWrongLength() {
        assertFailsWith<IllegalArgumentException> { rawToDerSignature(ByteArray(63)) }
        assertFailsWith<IllegalArgumentException> { rawToDerSignature(ByteArray(65)) }
    }
}
