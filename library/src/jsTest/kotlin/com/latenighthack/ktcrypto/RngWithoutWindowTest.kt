package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class RngWithoutWindowTest {
    private fun hasWindow(): Boolean = js("typeof window !== 'undefined'").unsafeCast<Boolean>()

    private fun isNode(): Boolean =
        js("typeof process !== 'undefined' && process.versions != null && process.versions.node != null").unsafeCast<Boolean>()

    @Test
    fun nodeHasNoWindowShim() {
        // Guards the test itself: under Node nothing may have defined `window`.
        if (isNode()) assertTrue(!hasWindow(), "window must not be defined under Node")
    }

    @Test
    fun randomBytesWorksWithoutWindow() = runTest {
        val a = RNG.randomBytes(32)
        val b = RNG.randomBytes(32)
        assertEquals(32, a.size)
        assertNotEquals(a.toList(), b.toList())
        assertTrue(a.any { it != 0.toByte() })

        val filled = RNG.randomBytes(ByteArray(32))
        assertTrue(filled.any { it != 0.toByte() })
    }
}
