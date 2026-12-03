package com.latenighthack.ktcrypto

internal fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
internal fun ByteArray.toHex(): String = joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

internal const val N_HEX = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
internal const val N_MINUS_1_HEX = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"
internal const val N_PLUS_1_HEX = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552"

internal val ONE: ByteArray get() = ByteArray(32).also { it[31] = 1 }
