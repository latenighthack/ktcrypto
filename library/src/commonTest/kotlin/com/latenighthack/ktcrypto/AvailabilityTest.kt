package com.latenighthack.ktcrypto

import kotlin.test.Test
import kotlin.test.assertTrue

class AvailabilityTest {
    // On Linux this requires libcrypto.so.3 on the test machine.
    @Test fun backendIsAvailable() = assertTrue(KtCrypto.isAvailable())
}
