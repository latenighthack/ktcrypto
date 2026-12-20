package com.latenighthack.ktcrypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/** Origin label for the messages [HpkeSealSampleTest] prints (e.g. "JVM", "iOS", "JS-node"). */
internal expect val xwingTestOrigin: String

private val hpke = Hpke.XWingSha256Aes256Gcm

private suspend fun open(v: XWingSealedVector): ByteArray =
    hpke.open(XWing.privateKeyFromSeed(hex(v.seed)), hex(v.enc), hex(v.info), hex(v.aad), hex(v.ciphertext))

/** X-Wing KEM: keys from fixed seeds, the draft's known answers and draft-ietf-hpke-pq's KEM values. */
class XWingKemTest {
    @Test fun publicKeysFromFixedSeedsMatchGo() = runTest {
        if (!XWing.isAvailable()) return@runTest
        for (k in XWingVectors.keys) {
            val pair = XWing.keyPairFromSeed(hex(k.seed))
            assertEquals(k.publicKey, pair.publicKey.encode().toHex(), k.name)
            assertEquals(k.seed, pair.privateKey.encode().toHex(), k.name)
            assertEquals(k.publicKey, XWing.publicKey(XWing.privateKeyFromSeed(hex(k.seed))).encode().toHex(), k.name)
        }
    }

    @Test fun draftKnownAnswers() = runTest {
        if (!XWing.isAvailable()) return@runTest
        assertEquals(XWing.XWING_DRAFT, XWingVectors.XWING_DRAFT)
        assertEquals(3, XWingVectors.draft.size)
        for ((i, v) in XWingVectors.draft.withIndex()) {
            val sk = XWing.privateKeyFromSeed(hex(v.seed))
            assertEquals(v.publicKey, XWing.publicKey(sk).encode().toHex(), "draft vector $i public key")
            assertEquals(v.sharedSecret, XWing.decapsulate(sk, hex(v.ciphertext)).toHex(), "draft vector $i decapsulation")
            // Encapsulation is randomized; backends with a derandomized variant check it too.
            val derand = xwingEncapsulateDerand(hex(v.publicKey), hex(v.eseed))
            if (derand != null) {
                assertEquals(v.ciphertext, derand.ciphertext.toHex(), "draft vector $i encapsulation ciphertext")
                assertEquals(v.sharedSecret, derand.sharedSecret.toHex(), "draft vector $i encapsulation secret")
            }
        }
    }

    @Test fun hpkePqDraftKemAndKeySchedule() = runTest {
        if (!XWing.isAvailable()) return@runTest
        for ((i, v) in XWingVectors.hpkePq.withIndex()) {
            val sk = XWing.privateKeyFromSeed(hex(v.seed))
            assertEquals(v.publicKey, XWing.publicKey(sk).encode().toHex(), "hpke-pq $i public key")
            val ss = XWing.decapsulate(sk, hex(v.enc))
            assertEquals(v.sharedSecret, ss.toHex(), "hpke-pq $i shared secret")
            if (v.kdfId == 1) {
                val (key, nonce) = hpkeKeySchedule(hpkeSuiteId(0x647a, v.kdfId, v.aeadId), ss, hex(v.info), hex(v.key).size)
                assertEquals(v.key, key.toHex(), "hpke-pq $i key")
                assertEquals(v.baseNonce, nonce.toHex(), "hpke-pq $i base_nonce")
            }
        }
        assertTrue(XWingVectors.hpkePq.any { it.kdfId == 1 })
    }

    @Test fun encapsulateDecapsulateRoundTrip() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val pair = XWing.generateKeyPair()
        assertEquals(XWing.SEED_SIZE, pair.privateKey.encode().size)
        assertEquals(XWing.PUBLIC_KEY_SIZE, pair.publicKey.encode().size)
        val a = XWing.encapsulate(pair.publicKey)
        val b = XWing.encapsulate(pair.publicKey)
        assertEquals(XWing.CIPHERTEXT_SIZE, a.ciphertext.size)
        assertEquals(XWing.SHARED_SECRET_SIZE, a.sharedSecret.size)
        assertNotEquals(a.ciphertext.toHex(), b.ciphertext.toHex())
        assertContentEquals(a.sharedSecret, XWing.decapsulate(pair.privateKey, a.ciphertext))
        assertContentEquals(b.sharedSecret, XWing.decapsulate(pair.privateKey, b.ciphertext))
        // Restoring from the seed gives the same key.
        val restored = XWing.keyPairFromSeed(pair.privateKey.encode())
        assertEquals(pair.publicKey, restored.publicKey)
        assertContentEquals(a.sharedSecret, XWing.decapsulate(restored.privateKey, a.ciphertext))
    }

    @Test fun tamperedCiphertextGivesAnotherSecret() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val pair = XWing.keyPairFromSeed(hex(XWingVectors.keys[3].seed))
        val e = XWing.encapsulate(pair.publicKey)
        for (index in listOf(0, 1087, 1088, 1119)) {
            val tampered = e.ciphertext.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertNotEquals(e.sharedSecret.toHex(), XWing.decapsulate(pair.privateKey, tampered).toHex(), "byte $index")
        }
    }

    @Test fun generatedKeysDiffer() = runTest {
        if (!XWing.isAvailable()) return@runTest
        assertNotEquals(XWing.generateKeyPair().publicKey, XWing.generateKeyPair().publicKey)
    }
}

/** Input validation; none of these need a backend except where noted. */
class XWingValidationTest {
    @Test fun seedMustBe32Bytes() = runTest {
        for (size in listOf(0, 31, 33, 64)) {
            assertFailsWith<IllegalArgumentException> { XWing.privateKeyFromSeed(ByteArray(size)) }
        }
        assertEquals(32, XWing.privateKeyFromSeed(ByteArray(32)).encode().size)
    }

    @Test fun privateKeyCopiesItsSeed() = runTest {
        val seed = ByteArray(32) { it.toByte() }
        val sk = XWing.privateKeyFromSeed(seed)
        seed[0] = 99
        sk.encode()[1] = 99
        assertContentEquals(ByteArray(32) { it.toByte() }, sk.encode())
        assertFalse(sk.toString().contains("00010203"))
    }

    @Test fun publicKeysDecodeAndRoundTrip() {
        for (k in XWingVectors.keys) {
            assertEquals(k.publicKey, XWingPublicKey.decode(hex(k.publicKey)).encode().toHex())
        }
    }

    @Test fun invalidPublicKeysAreRejectedLikeGo() {
        assertEquals(5, XWingVectors.invalidPublicKeys.size)
        for ((name, key) in XWingVectors.invalidPublicKeys) {
            assertFailsWith<IllegalArgumentException>(name) { XWingPublicKey.decode(hex(key)) }
        }
    }

    @Test fun decapsulateRejectsWrongSizesAndLowOrderPoints() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val sk = XWing.privateKeyFromSeed(hex(XWingVectors.keys[3].seed))
        for (size in listOf(0, 1088, 1119, 1121)) {
            assertFailsWith<IllegalArgumentException>("size $size") { XWing.decapsulate(sk, ByteArray(size)) }
        }
        val lowOrder = XWingVectors.negatives.filter { it.name.startsWith("low-order") }
        assertEquals(7, lowOrder.size)
        for (n in lowOrder) {
            assertFailsWith<IllegalArgumentException>(n.name) { XWing.decapsulate(sk, hex(n.enc)) }
        }
    }

    @Test fun encapsulateRejectsALowOrderX25519PublicKey() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val pk = hex(XWingVectors.keys[3].publicKey)
        ByteArray(32).copyInto(pk, 1184) // u = 0
        assertFailsWith<IllegalArgumentException> { XWing.encapsulate(XWingPublicKey.decode(pk)) }
        assertFailsWith<IllegalArgumentException> { hpke.seal(XWingPublicKey.decode(pk), ByteArray(0), ByteArray(0), ByteArray(0)) }
    }

    @Test fun unavailablePlatformsThrowUnsupportedOperation() = runTest {
        if (XWing.isAvailable()) return@runTest
        val sk = XWing.privateKeyFromSeed(ByteArray(32))
        val pk = XWingPublicKey.decode(hex(XWingVectors.keys[0].publicKey))
        assertFailsWith<UnsupportedOperationException> { XWing.generateKeyPair() }
        assertFailsWith<UnsupportedOperationException> { XWing.publicKey(sk) }
        assertFailsWith<UnsupportedOperationException> { XWing.encapsulate(pk) }
        assertFailsWith<UnsupportedOperationException> { XWing.decapsulate(sk, ByteArray(XWing.CIPHERTEXT_SIZE)) }
        assertFailsWith<UnsupportedOperationException> { hpke.seal(pk, ByteArray(0), ByteArray(0), ByteArray(0)) }
        val v = XWingVectors.goSealed[0]
        assertFailsWith<UnsupportedOperationException> { open(v) }
    }
}

/** HPKE X-Wing / HKDF-SHA256 / AES-256-GCM against Go 1.26 crypto/hpke and across ktcrypto platforms. */
class HpkeXWingTest {
    @Test fun opensGoSealedMessages() = runTest {
        if (!XWing.isAvailable()) return@runTest
        assertTrue(XWingVectors.goSealed.size >= 9)
        for (v in XWingVectors.goSealed) {
            assertEquals(v.plaintext, open(v).toHex(), v.name)
        }
    }

    @Test fun opensMessagesSealedByEveryKtcryptoPlatform() = runTest {
        if (!XWing.isAvailable()) return@runTest
        assertTrue(XWingVectors.ktcryptoSealed.isNotEmpty())
        for (v in XWingVectors.ktcryptoSealed) {
            assertEquals(v.plaintext, open(v).toHex(), "${v.origin}: ${v.name}")
        }
    }

    @Test fun negativeVectorsFailWithHpkeOpenException() = runTest {
        if (!XWing.isAvailable()) return@runTest
        assertTrue(XWingVectors.negatives.size >= 28)
        for (n in XWingVectors.negatives) {
            try {
                val plaintext = hpke.open(XWing.privateKeyFromSeed(hex(n.seed)), hex(n.enc), hex(n.info), hex(n.aad), hex(n.ciphertext))
                fail("${n.name}: opened to ${plaintext.toHex()}")
            } catch (e: HpkeOpenException) {
                // expected
            }
        }
    }

    @Test fun sealOpenRoundTrip() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val pair = XWing.generateKeyPair()
        val cases = listOf(
            Triple(ByteArray(0), ByteArray(0), ByteArray(0)),
            Triple("info".encodeToByteArray(), "aad".encodeToByteArray(), "hello".encodeToByteArray()),
            Triple(ByteArray(300) { it.toByte() }, ByteArray(70000) { (it * 7).toByte() }, ByteArray(100_000) { (it * 13).toByte() }),
        )
        for ((info, aad, plaintext) in cases) {
            val sealed = hpke.seal(pair.publicKey, info, aad, plaintext)
            assertEquals(Hpke.XWingSha256Aes256Gcm.ENC_SIZE, sealed.enc.size)
            assertEquals(plaintext.size + Hpke.XWingSha256Aes256Gcm.TAG_SIZE, sealed.ciphertext.size)
            assertContentEquals(plaintext, hpke.open(pair.privateKey, sealed.enc, info, aad, sealed.ciphertext))
        }
    }

    @Test fun sealingTwiceDiffers() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val pk = XWingPublicKey.decode(hex(XWingVectors.keys[3].publicKey))
        val a = hpke.seal(pk, ByteArray(0), ByteArray(0), "same".encodeToByteArray())
        val b = hpke.seal(pk, ByteArray(0), ByteArray(0), "same".encodeToByteArray())
        assertNotEquals(a.enc.toHex(), b.enc.toHex())
        assertNotEquals(a.ciphertext.toHex(), b.ciphertext.toHex())
    }

    @Test fun ownTamperingFails() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val pair = XWing.generateKeyPair()
        val info = "info".encodeToByteArray()
        val aad = "aad".encodeToByteArray()
        val s = hpke.seal(pair.publicKey, info, aad, "secret message".encodeToByteArray())
        fun flip(b: ByteArray, i: Int) = b.copyOf().also { it[i] = (it[i].toInt() xor 0x80).toByte() }
        val other = XWing.generateKeyPair().privateKey
        val attempts = listOf(
            suspend { hpke.open(other, s.enc, info, aad, s.ciphertext) },
            suspend { hpke.open(pair.privateKey, flip(s.enc, 500), info, aad, s.ciphertext) },
            suspend { hpke.open(pair.privateKey, flip(s.enc, 1100), info, aad, s.ciphertext) },
            suspend { hpke.open(pair.privateKey, s.enc, info, aad, flip(s.ciphertext, 3)) },
            suspend { hpke.open(pair.privateKey, s.enc, info, aad, flip(s.ciphertext, s.ciphertext.size - 1)) },
            suspend { hpke.open(pair.privateKey, s.enc, "Info".encodeToByteArray(), aad, s.ciphertext) },
            suspend { hpke.open(pair.privateKey, s.enc, info, ByteArray(0), s.ciphertext) },
            suspend { hpke.open(pair.privateKey, s.enc.copyOf(1119), info, aad, s.ciphertext) },
            suspend { hpke.open(pair.privateKey, s.enc, info, aad, s.ciphertext.copyOf(15)) },
        )
        for ((i, attempt) in attempts.withIndex()) {
            assertFailsWith<HpkeOpenException>("attempt $i") { attempt() }
        }
    }
}

/**
 * Seals fixed messages to a fixed key and prints them as `XWING-HPKE-SEALED ...` lines, which
 * `scripts/xwing-vectors` opens with Go (`go run . verify` / `collect`) — see scripts/xwing-vectors/README.md.
 * Each message is also opened here.
 */
class HpkeSealSampleTest {
    @Test fun sealAndPrintSamples() = runTest {
        if (!XWing.isAvailable()) return@runTest
        val key = XWingVectors.keys[3]
        val pk = XWingPublicKey.decode(hex(key.publicKey))
        val sk = XWing.privateKeyFromSeed(hex(key.seed))
        val samples = listOf(
            Triple("empty", Pair(ByteArray(0), ByteArray(0)), ByteArray(0)),
            Triple("short ascii", Pair("slowpost info".encodeToByteArray(), "slowpost aad".encodeToByteArray()), "hello from $xwingTestOrigin".encodeToByteArray()),
            Triple("binary 4096", Pair(ByteArray(256) { it.toByte() }, ByteArray(1000) { (it * 7 + 3).toByte() }), ByteArray(4096) { (it * 13 + 5).toByte() }),
        )
        for ((name, infoAad, plaintext) in samples) {
            val (info, aad) = infoAad
            val sealed = hpke.seal(pk, info, aad, plaintext)
            assertContentEquals(plaintext, hpke.open(sk, sealed.enc, info, aad, sealed.ciphertext))
            println(
                "XWING-HPKE-SEALED origin=$xwingTestOrigin name=${name.replace(' ', '_')} seed=${key.seed} " +
                    "info=${info.toHex()} aad=${aad.toHex()} plaintext=${plaintext.toHex()} " +
                    "enc=${sealed.enc.toHex()} ciphertext=${sealed.ciphertext.toHex()}",
            )
        }
    }
}
