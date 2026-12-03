@file:OptIn(ExperimentalForeignApi::class)

package com.latenighthack.ktcrypto

import com.latenighthack.ktcrypto.openssl.*
import kotlinx.cinterop.*
import platform.posix.size_tVar

private const val GROUP_NAME = "prime256v1"
private const val SCALAR_SIZE = 32
private const val COMPRESSED_SIZE = 33
private const val UNCOMPRESSED_SIZE = 65

// Keys hold raw bytes (32-byte scalar, 33-byte compressed point); EVP_PKEYs live only for one call.

private val ecdhImplementation = object : KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey> {
    override suspend fun sharedSecret(privateKey: Secp256r1PrivateKey, publicKey: Secp256r1PublicKey): ByteArray =
        openssl {
            withPrivateKey(privateKey.internalKey) { own ->
                withPublicKey(publicKey.internalKey) { peer ->
                    withKeyContext(own) { context ->
                        api.EVP_PKEY_derive_init!!.invoke(context).check("EVP_PKEY_derive_init")
                        api.EVP_PKEY_derive_set_peer!!.invoke(context, peer).check("EVP_PKEY_derive_set_peer")
                        val length = mem.alloc<size_tVar>()
                        length.value = SCALAR_SIZE.convert()
                        val out = buffer(SCALAR_SIZE)
                        api.EVP_PKEY_derive!!.invoke(context, out, length.ptr).check("EVP_PKEY_derive")
                        check(length.value.toInt() == SCALAR_SIZE) { "unexpected ECDH secret length" }
                        out.bytes(SCALAR_SIZE)
                    }
                }
            }
        }
}

actual val Secp256r1.Companion.ECDH: KeyAgreement<Secp256r1PublicKey, Secp256r1PrivateKey> get() = ecdhImplementation

actual class Secp256r1KeyPair(
    actual override val publicKey: Secp256r1PublicKey,
    actual override val privateKey: Secp256r1PrivateKey
) : KeyPair<Secp256r1PublicKey, Secp256r1PrivateKey> {
    actual companion object
}

actual class Secp256r1PublicKey(val internalKey: ByteArray) : PublicKey {
    actual override suspend fun verify(message: ByteArray, signature: ByteArray): Boolean = openssl {
        if (signature.size != 64) return@openssl false
        val der = rawToDerSignature(signature)
        // A key that does not decode cannot verify anything.
        if (compressedPoint(internalKey) == null) return@openssl false

        withPublicKey(internalKey) { key ->
            withDigestContext { context ->
                api.EVP_DigestVerifyInit!!.invoke(context, null, api.EVP_sha256!!.invoke(), null, key)
                    .check("EVP_DigestVerifyInit")
                // 0 = wrong or out-of-range signature, negative = unusable input: both are "not verified".
                api.EVP_DigestVerify!!.invoke(
                    context, native(der), der.size.convert(), native(message), message.size.convert(),
                ) == 1
            }
        }
    }

    actual companion object
}

actual suspend fun Secp256r1PublicKey.Companion.decode(encodedKey: ByteArray): Secp256r1PublicKey = openssl {
    require(encodedKey.size == COMPRESSED_SIZE) { "compressed P-256 public key must be 33 bytes" }
    require(encodedKey[0] == 2.toByte() || encodedKey[0] == 3.toByte()) { "invalid compressed point prefix" }
    Secp256r1PublicKey(requireNotNull(compressedPoint(encodedKey)) { "invalid P-256 public key" })
}

actual suspend fun Secp256r1PublicKey.encode(): ByteArray {
    requireLibCrypto()
    return internalKey.copyOf()
}

actual class Secp256r1PrivateKey(val internalKey: ByteArray) : PrivateKey {
    actual override suspend fun sign(message: ByteArray): ByteArray = openssl {
        withPrivateKey(internalKey) { key ->
            withDigestContext { context ->
                api.EVP_DigestSignInit!!.invoke(context, null, api.EVP_sha256!!.invoke(), null, key)
                    .check("EVP_DigestSignInit")
                val data = native(message)
                // A P-256 DER signature is at most 72 bytes.
                val capacity = 80
                val length = mem.alloc<size_tVar>()
                length.value = capacity.convert()
                val der = buffer(capacity)
                api.EVP_DigestSign!!.invoke(context, der, length.ptr, data, message.size.convert())
                    .check("EVP_DigestSign")
                derToRawSignature(der.bytes(length.value.toInt()))
            }
        }
    }

    actual companion object
}

actual suspend fun Secp256r1PrivateKey.Companion.fromRaw(raw: ByteArray): Secp256r1PrivateKey {
    requireLibCrypto()
    require(isValidP256Scalar(raw)) { "invalid P-256 private key scalar" }
    return Secp256r1PrivateKey(raw.copyOf())
}

actual suspend fun Secp256r1PrivateKey.encode(): ByteArray {
    requireLibCrypto()
    return internalKey.copyOf()
}

actual suspend fun Secp256r1KeyPair.Companion.generate(): Secp256r1KeyPair = openssl {
    // The EVP_PKEY_CTX route rather than the variadic EVP_PKEY_Q_keygen.
    val context = api.EVP_PKEY_CTX_new_from_name!!.invoke(null, "EC".cstr.getPointer(mem), null)
        .orFail("EVP_PKEY_CTX_new_from_name")
    try {
        api.EVP_PKEY_keygen_init!!.invoke(context).check("EVP_PKEY_keygen_init")
        api.EVP_PKEY_CTX_set_group_name!!.invoke(context, "P-256".cstr.getPointer(mem))
            .check("EVP_PKEY_CTX_set_group_name")
        val slot = mem.alloc<CPointerVar<EVP_PKEY>>()
        api.EVP_PKEY_generate!!.invoke(context, slot.ptr).check("EVP_PKEY_generate")
        val key = slot.value.orFail("EVP_PKEY_generate")
        try {
            Secp256r1KeyPair(
                publicKey = Secp256r1PublicKey(publicPointOf(key)),
                privateKey = Secp256r1PrivateKey(scalarOf(key)),
            )
        } finally {
            api.EVP_PKEY_free!!.invoke(key)
        }
    } finally {
        api.EVP_PKEY_CTX_free!!.invoke(context)
    }
}

actual suspend fun Secp256r1KeyPair.Companion.fromPrivateKey(raw: ByteArray): Secp256r1KeyPair? = openssl {
    if (!isValidP256Scalar(raw)) return@openssl null
    Secp256r1KeyPair(
        publicKey = Secp256r1PublicKey(publicPointFor(raw)),
        privateKey = Secp256r1PrivateKey(raw.copyOf()),
    )
}

/** The scalar of a generated key, left-padded to exactly 32 bytes. */
private fun OpenSslScope.scalarOf(key: CPointer<EVP_PKEY>): ByteArray {
    val slot = mem.alloc<CPointerVar<BIGNUM>>()
    api.EVP_PKEY_get_bn_param!!.invoke(key, "priv".cstr.getPointer(mem), slot.ptr).check("get private key")
    val scalar = slot.value.orFail("get private key")
    try {
        val out = buffer(SCALAR_SIZE)
        check(api.BN_bn2binpad!!.invoke(scalar, out, SCALAR_SIZE) == SCALAR_SIZE) { "OpenSSL BN_bn2binpad failed" }
        return out.bytes(SCALAR_SIZE)
    } finally {
        api.BN_clear_free!!.invoke(scalar)
    }
}

/** The compressed public point of a generated key (OpenSSL reports it uncompressed by default). */
private fun OpenSslScope.publicPointOf(key: CPointer<EVP_PKEY>): ByteArray {
    val out = buffer(UNCOMPRESSED_SIZE)
    val length = mem.alloc<size_tVar>()
    api.EVP_PKEY_get_octet_string_param!!.invoke(
        key, "pub".cstr.getPointer(mem), out, UNCOMPRESSED_SIZE.convert(), length.ptr,
    ).check("get public key")
    return compressedPoint(out.bytes(length.value.toInt())).orFail("public key encoding")
}

private inline fun <T> OpenSslScope.withGroup(block: (CPointer<EC_GROUP>) -> T): T {
    val group = api.EC_GROUP_new_by_curve_name!!.invoke(NID_X9_62_prime256v1).orFail("EC_GROUP_new_by_curve_name")
    return try {
        block(group)
    } finally {
        api.EC_GROUP_free!!.invoke(group)
    }
}

private inline fun <T> OpenSslScope.withPoint(group: CPointer<EC_GROUP>, block: (CPointer<EC_POINT>) -> T): T {
    val point = api.EC_POINT_new!!.invoke(group).orFail("EC_POINT_new")
    return try {
        block(point)
    } finally {
        api.EC_POINT_free!!.invoke(point)
    }
}

private fun OpenSslScope.compress(group: CPointer<EC_GROUP>, point: CPointer<EC_POINT>): ByteArray {
    val out = buffer(COMPRESSED_SIZE)
    val written = api.EC_POINT_point2oct!!.invoke(
        group, point, POINT_CONVERSION_COMPRESSED, out, COMPRESSED_SIZE.convert(), null,
    )
    check(written.toInt() == COMPRESSED_SIZE) { "OpenSSL EC_POINT_point2oct failed" }
    return out.bytes(COMPRESSED_SIZE)
}

/** Parses an encoded point, checking it is on the curve, and returns it compressed; null if invalid. */
private fun OpenSslScope.compressedPoint(encoded: ByteArray): ByteArray? = withGroup { group ->
    withPoint(group) { point ->
        val parsed = encoded.isNotEmpty() && api.EC_POINT_oct2point!!.invoke(
            group, point, native(encoded), encoded.size.convert(), null,
        ) == 1
        if (parsed) compress(group, point) else null
    }
}

/** d·G, compressed. */
private fun OpenSslScope.publicPointFor(scalar: ByteArray): ByteArray = withGroup { group ->
    withScalar(scalar) { d ->
        withPoint(group) { point ->
            api.EC_POINT_mul!!.invoke(group, point, d, null, null, null).check("EC_POINT_mul")
            compress(group, point)
        }
    }
}

private inline fun <T> OpenSslScope.withScalar(scalar: ByteArray, block: (CPointer<BIGNUM>) -> T): T {
    val bytes = native(scalar)
    try {
        val number = api.BN_bin2bn!!.invoke(bytes, scalar.size, null).orFail("BN_bin2bn")
        return try {
            block(number)
        } finally {
            api.BN_clear_free!!.invoke(number)
        }
    } finally {
        for (i in scalar.indices) bytes[i] = 0u
    }
}

/** Builds an EVP_PKEY from the public point and, for a key pair, the private scalar. */
private inline fun <T> OpenSslScope.withKey(
    publicPoint: ByteArray,
    privateScalar: CPointer<BIGNUM>?,
    block: (CPointer<EVP_PKEY>) -> T,
): T {
    val key = buildKey(publicPoint, privateScalar)
    return try {
        block(key)
    } finally {
        api.EVP_PKEY_free!!.invoke(key)
    }
}

private fun OpenSslScope.buildKey(publicPoint: ByteArray, privateScalar: CPointer<BIGNUM>?): CPointer<EVP_PKEY> {
    val builder = api.OSSL_PARAM_BLD_new!!.invoke().orFail("OSSL_PARAM_BLD_new")
    try {
        api.OSSL_PARAM_BLD_push_utf8_string!!.invoke(
            builder, "group".cstr.getPointer(mem), GROUP_NAME.cstr.getPointer(mem), 0.convert(),
        ).check("push group")
        api.OSSL_PARAM_BLD_push_octet_string!!.invoke(
            builder, "pub".cstr.getPointer(mem), native(publicPoint), publicPoint.size.convert(),
        ).check("push public key")
        if (privateScalar != null) {
            api.OSSL_PARAM_BLD_push_BN!!.invoke(builder, "priv".cstr.getPointer(mem), privateScalar)
                .check("push private key")
        }
        val params = api.OSSL_PARAM_BLD_to_param!!.invoke(builder).orFail("OSSL_PARAM_BLD_to_param")
        try {
            val context = api.EVP_PKEY_CTX_new_from_name!!.invoke(null, "EC".cstr.getPointer(mem), null)
                .orFail("EVP_PKEY_CTX_new_from_name")
            try {
                api.EVP_PKEY_fromdata_init!!.invoke(context).check("EVP_PKEY_fromdata_init")
                val slot = mem.alloc<CPointerVar<EVP_PKEY>>()
                val selection = if (privateScalar != null) EVP_PKEY_KEYPAIR else EVP_PKEY_PUBLIC_KEY
                api.EVP_PKEY_fromdata!!.invoke(context, slot.ptr, selection, params).check("EVP_PKEY_fromdata")
                return slot.value.orFail("EVP_PKEY_fromdata")
            } finally {
                api.EVP_PKEY_CTX_free!!.invoke(context)
            }
        } finally {
            api.OSSL_PARAM_free!!.invoke(params)
        }
    } finally {
        api.OSSL_PARAM_BLD_free!!.invoke(builder)
    }
}

private inline fun <T> OpenSslScope.withPublicKey(compressed: ByteArray, block: (CPointer<EVP_PKEY>) -> T): T =
    withKey(compressed, null, block)

private inline fun <T> OpenSslScope.withPrivateKey(scalar: ByteArray, block: (CPointer<EVP_PKEY>) -> T): T {
    // The key classes have public constructors, so the scalar may not have been validated yet.
    check(isValidP256Scalar(scalar)) { "invalid P-256 private key scalar" }
    val publicPoint = publicPointFor(scalar)
    return withScalar(scalar) { d -> withKey(publicPoint, d, block) }
}

private inline fun <T> OpenSslScope.withKeyContext(
    key: CPointer<EVP_PKEY>,
    block: (CPointer<EVP_PKEY_CTX>) -> T,
): T {
    val context = api.EVP_PKEY_CTX_new_from_pkey!!.invoke(null, key, null).orFail("EVP_PKEY_CTX_new_from_pkey")
    return try {
        block(context)
    } finally {
        api.EVP_PKEY_CTX_free!!.invoke(context)
    }
}

private inline fun <T> OpenSslScope.withDigestContext(block: (CPointer<EVP_MD_CTX>) -> T): T {
    val context = api.EVP_MD_CTX_new!!.invoke().orFail("EVP_MD_CTX_new")
    return try {
        block(context)
    } finally {
        api.EVP_MD_CTX_free!!.invoke(context)
    }
}
