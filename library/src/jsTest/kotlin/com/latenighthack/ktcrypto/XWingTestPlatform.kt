package com.latenighthack.ktcrypto

/** Origin label for HpkeSealSampleTest output. */
internal actual val xwingTestOrigin: String =
    if (js("typeof process !== 'undefined' && process.versions != null && process.versions.node != null").unsafeCast<Boolean>()) "JS-node" else "JS-browser"
