package com.latenighthack.ktcrypto

/** Origin label for HpkeSealSampleTest output: "iOS" or "macOS". */
@OptIn(kotlin.experimental.ExperimentalNativeApi::class)
internal actual val xwingTestOrigin: String =
    if (kotlin.native.Platform.osFamily == kotlin.native.OsFamily.IOS) "iOS" else "macOS"
