import org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidLibrary)
    id("com.vanniktech.maven.publish.base")
    id("io.github.ttypic.swiftklib") version "0.6.3"
}

// Unique archive base name so the published jvm/js artifacts are `ktcrypto-library-*` rather than the
// generic `library-*` (the project name). Otherwise two `:library` modules at the same version (e.g.
// ktcrypto + ktstore both 0.0.8) collide as `library-jvm-<v>.jar` in a consumer's application
// distribution, which Gradle 9 rejects as a duplicate.
base { archivesName.set("ktcrypto-library") }

kotlin {
    js {
        browser()
        nodejs()
    }
    jvm {
    }
    // Windows: CNG (bcrypt/ncrypt) through the built-in platform.windows bindings.
    // The ncrypt cinterop only carries -lncrypt -lbcrypt into the klib, for consumers' binaries.
    mingwX64 {
        compilations.getByName("main").cinterops.create("ncrypt")
    }
    androidTarget {
        publishLibraryVariants("release")
        @OptIn(ExperimentalKotlinGradlePluginApi::class)
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_1_8)
        }
    }
    listOf(
        iosX64(),
        iosArm64(),
        iosSimulatorArm64(),
        macosArm64(),
        macosX64()
    ).forEach {
        it.compilations {
            val main by getting {
                cinterops {
                    create("KtCrypto")
                }
            }
        }
    }

    listOf(
        linuxX64(),
        linuxArm64()
    ).forEach { target ->
        // Bindings only: libcrypto is dlopen'ed at run time, so there are deliberately no linkerOpts.
        target.compilations.getByName("main").cinterops.create("libcrypto") {
            defFile(file("src/nativeInterop/cinterop/libcrypto.def"))
            includeDirs(file("src/nativeInterop/openssl/include"))
        }
        // Test-only: scripts/linux-symbol-check.sh inspects what a shared library built from ktcrypto exports.
        if (providers.gradleProperty("ktcryptoSymbolCheck").isPresent) {
            target.binaries.sharedLib("ktcryptoProbe", listOf(org.jetbrains.kotlin.gradle.plugin.mpp.NativeBuildType.DEBUG))
        }
    }

    sourceSets {
        val commonMain by getting {
            dependencies {
                implementation(libs.kotlinx.coroutines.core)
            }
        }
        val jvmMain by getting {
            dependencies {
                implementation(libs.bouncycastle.jvm)
            }
        }
        val androidMain by getting {
            dependencies {
                // Same BouncyCastle as the JVM: X-Wing needs ML-KEM, which bcprov-jdk15on 1.70 lacks.
                implementation(libs.bouncycastle.jvm)
            }
        }
        val jsMain by getting {
            dependencies {
                // X-Wing. Exact version; it pins @noble/curves, @noble/hashes and @noble/ciphers 2.4.0 exactly.
                implementation(npm("@noble/post-quantum", "0.7.1"))
            }
        }
        val commonTest by getting {
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.kotlinx.coroutines.test)
            }
        }
    }
}

android {
    namespace = "com.latenighthack.ktcrypto"
    compileSdk = libs.versions.android.compileSdk.get().toInt()
    defaultConfig {
        minSdk = libs.versions.android.minSdk.get().toInt()
    }
}

mavenPublishing {
    coordinates("com.latenighthack.ktcrypto", "ktcrypto-library", version.toString())

    pom {
        name.set("ktcrypto")
        description.set("A native Kotlin implementation of protocol buffers")
        inceptionYear.set("2024")
        url.set("https://github.com/latenighthack/ktcrypto/")
        licenses {
            license {
                name.set("The Apache License, Version 2.0")
                url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
            }
        }
        developers {
            developer {
                id.set("mproberts")
                name.set("Mike Roberts")
                url.set("https://github.com/mproberts/")
            }
        }
        scm {
            url.set("https://github.com/latenighthack/ktcrypto/")
            connection.set("scm:git:git://github.com/latenighthack/ktcrypto.git")
            developerConnection.set("scm:git:ssh://git@github.com/latenighthack/ktcrypto.git")
        }
    }
}

swiftklib {
    create("KtCrypto") {
        path = file("native/KtCrypto")
        packageName("com.latenighthack.objclibs.ktcrypto")
        minIos = 16 // CryptoKit compressedRepresentation (SEC1) requires iOS 16+
        minMacos = 13 // same API: compressedRepresentation requires macOS 13+ (the iOS 16 release)
    }
}

// Kotlin only creates a test task for linuxX64. This one runs the arm64 test binary through Docker on an
// x64 Linux host (needs qemu binfmt support for linux/arm64). It is not registered on arm64 hosts:
// Kotlin/Native has no Linux arm64 host toolchain, so Gradle cannot build there. CI links the binary on x64
// (linkDebugTestLinuxArm64) and runs test.kexe directly on an arm64 runner (.github/workflows/conformance.yml).
if (System.getProperty("os.name") == "Linux" && System.getProperty("os.arch") != "aarch64") {
    val linuxArm64Test = tasks.register<Exec>("linuxArm64Test") {
        group = "verification"
        description = "Runs the linuxArm64 tests in Docker."
        dependsOn("linkDebugTestLinuxArm64")
        val kexe = layout.buildDirectory.file("bin/linuxArm64/debugTest/test.kexe").get().asFile.absolutePath
        commandLine(rootProject.file("scripts/linux-test.sh").absolutePath, "--arch", "arm64", kexe)
    }
    tasks.named("allTests") { dependsOn(linuxArm64Test) }
}
