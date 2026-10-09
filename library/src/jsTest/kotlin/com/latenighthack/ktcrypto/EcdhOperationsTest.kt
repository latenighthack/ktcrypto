package com.latenighthack.ktcrypto

import kotlin.test.*
import kotlinx.coroutines.*
import kotlin.js.Promise

class EcdhOperationsTest {
    @Test fun sharedSecretSurvivesKeyExportAndImport(): Promise<Unit> = CoroutineScope(Dispatchers.Default).promise {
        val a = requireNotNull(Secp256r1KeyPair.fromPrivateKey(ByteArray(32).also { it[31] = 1 }))
        val b = requireNotNull(Secp256r1KeyPair.fromPrivateKey(ByteArray(32).also { it[31] = 2 }))
        val publicA = Secp256r1PublicKey.decode(a.publicKey.encode())
        val publicB = Secp256r1PublicKey.decode(b.publicKey.encode())
        val left = Secp256r1.ECDH.sharedSecret(a.privateKey, publicB)
        val right = Secp256r1.ECDH.sharedSecret(b.privateKey, publicA)
        assertContentEquals(left, right)
        val expected = "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        assertContentEquals(expected, left)
        val message = "operations interoperability".encodeToByteArray()
        val signature = a.privateKey.sign(message)
        assertTrue(publicA.verify(message, signature))
        assertFalse(publicB.verify(message, signature))
        // NIST AES-GCM vector proves compatibility with the existing IV|ciphertext|tag wire format.
        val zeroKey = AESSymmetricKey.decodeKey(ByteArray(16))
        val wire = "0000000000000000000000000388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        assertContentEquals(ByteArray(16), AES.GCM.decrypt(zeroKey, wire))
        val generated = AES.generateKey(256)
        assertEquals(32, generated.encodePublic().size)
        val imported = AESSymmetricKey.decodeKey(generated.encodePublic())
        val encrypted = AES.GCM.encrypt(generated, message)
        assertEquals(12 + message.size + 16, encrypted.size)
        assertContentEquals(message, AES.GCM.decrypt(imported, encrypted))
        encrypted[encrypted.lastIndex] = (encrypted.last() + 1).toByte()
        assertFails { AES.GCM.decrypt(imported, encrypted) }
        Unit
    }
}
