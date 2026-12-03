@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import com.latenighthack.ktcrypto.openssl.*
import kotlinx.cinterop.*
import kotlinx.coroutines.test.runTest
import platform.posix.getenv
import kotlin.test.*

class LibCryptoTest {
    /** Runs every public operation with the loader pointed at [library] (null: the real one). */
    private suspend fun assertAllUnsupported(library: String?, expected: String) {
        // Built from raw bytes so the operations on key objects can be reached without a backend.
        val scalar = ONE
        val privateKey = Secp256r1PrivateKey(scalar)
        val publicKey = Secp256r1PublicKey(ByteArray(33) { 2 })
        val aes = AESSymmetricKey(ByteArray(32))

        val previous = libCryptoSource
        if (library != null) libCryptoSource = lazy { loadLibCrypto(library) }
        try {
            assertFalse(KtCrypto.isAvailable())
            val operations: List<Pair<String, suspend () -> Any?>> = listOf(
                "digest" to { SHA256.digest(ByteArray(1)) },
                "randomBytes" to { RNG.randomBytes(8) },
                "randomBytes empty" to { RNG.randomBytes(0) },
                "generateKey" to { AES.generateKey() },
                "decodeKey" to { AESSymmetricKey.decodeKey(ByteArray(32)) },
                "encodePublic" to { aes.encodePublic() },
                "encrypt" to { AES.GCM.encrypt(aes, ByteArray(1)) },
                "decrypt" to { AES.GCM.decrypt(aes, ByteArray(40)) },
                "generate" to { Secp256r1KeyPair.generate() },
                "fromPrivateKey" to { Secp256r1KeyPair.fromPrivateKey(scalar) },
                "fromRaw" to { Secp256r1PrivateKey.fromRaw(scalar) },
                "private encode" to { privateKey.encode() },
                "public decode" to { Secp256r1PublicKey.decode(ByteArray(33) { 2 }) },
                "public encode" to { publicKey.encode() },
                "sign" to { privateKey.sign(ByteArray(1)) },
                "verify" to { publicKey.verify(ByteArray(1), ByteArray(64)) },
                "ecdh" to { Secp256r1.ECDH.sharedSecret(privateKey, publicKey) },
            )
            for ((name, operation) in operations) {
                val error = assertFailsWith<UnsupportedOperationException>(name) { operation() }
                assertContains(error.message.orEmpty(), expected, message = name)
            }
        } finally {
            libCryptoSource = previous
        }
    }

    @Test fun missingLibrary() = runTest {
        assertAllUnsupported("libktcrypto-absent.so.3", "libktcrypto-absent.so.3")
        assertTrue(KtCrypto.isAvailable())
    }

    @Test fun missingSymbol() = runTest {
        // libc loads fine and has none of the OpenSSL functions.
        assertAllUnsupported("libc.so.6", "missing symbol OpenSSL_version_num")
        assertTrue(KtCrypto.isAvailable())
    }

    /**
     * For a system that really has no libcrypto.so.3 (scripts/linux-missing-libcrypto-test.sh). Elsewhere
     * it does nothing; the rest of the suite cannot run on such a system.
     */
    @Test fun systemWithoutLibCrypto() = runTest {
        if (getenv("KTC_EXPECT_NO_LIBCRYPTO") == null) return@runTest
        assertAllUnsupported(null, LIBCRYPTO_NAME)
        println("missing-libcrypto: isAvailable() is false and every operation threw")
    }

    @Test fun everyFunctionComesFromLibCrypto3() {
        val api = requireLibCrypto()
        val count = ktc_function_count()
        assertTrue(count > 40, "function table has $count entries")
        for (i in 0 until count) {
            val owner = ktc_function_owner(api, i)?.toKString()
            assertNotNull(owner, "function $i")
            assertEquals(LIBCRYPTO_NAME, owner.substringAfterLast('/'), "function $i")
        }
    }

    /** scripts/linux-two-openssl-test.sh preloads a second "OpenSSL" and names it in this variable. */
    @Test fun otherOpenSslIsPresentWhenRequested() {
        val expected = getenv("KTC_EXPECT_OTHER_OPENSSL")?.toKString() ?: return
        for (name in listOf("OpenSSL_version_num", "EVP_sha256", "EVP_Digest", "RAND_bytes")) {
            val owner = ktc_global_symbol_owner(name)?.toKString()
            assertEquals(expected, owner?.substringAfterLast('/'), "global $name")
        }
        println("two-OpenSSL: global scope resolves to $expected; ktcrypto uses its own handle")
    }
}
