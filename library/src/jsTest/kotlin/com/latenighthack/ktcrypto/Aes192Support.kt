package com.latenighthack.ktcrypto

// Chrome's WebCrypto has no AES-192; Node (OpenSSL) does.
internal actual val platformLacksAes192: Boolean =
    !js("typeof process !== 'undefined' && process.versions != null && process.versions.node != null").unsafeCast<Boolean>()
