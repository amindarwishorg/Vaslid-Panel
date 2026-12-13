import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// Version (docs/v1.3.0-plan.md D1): versionCode = MAJOR*1e6 + MINOR*1e3 + PATCH
val appVersion = (findProperty("vaslid.version") as String?) ?: "1.0.0"
val appVersionCode = appVersion.substringBefore('-').split('.').map { it.toInt() }
    .let { (a, b, c) -> a * 1_000_000 + b * 1_000 + c }

// Release signing: the key never lives in the repository. The properties
// file (storeFile, storePassword, keyAlias, keyPassword) is read from
// VASLID_SIGNING (path) or ~/.config/vaslid/android-signing.properties.
val signingProps = Properties().apply {
    val p = System.getenv("VASLID_SIGNING")
        ?: "${System.getProperty("user.home")}/.config/vaslid/android-signing.properties"
    val f = file(p)
    if (f.isFile) f.inputStream().use { load(it) }
}

android {
    namespace = "com.vaslid.vpn"
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }

    defaultConfig {
        applicationId = "com.vaslid.vpn"
        minSdk = 26
        targetSdk = 37
        versionCode = appVersionCode
        versionName = appVersion
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }

    signingConfigs {
        if (signingProps.getProperty("storeFile") != null) {
            create("release") {
                storeFile = file(signingProps.getProperty("storeFile"))
                storePassword = signingProps.getProperty("storePassword")
                keyAlias = signingProps.getProperty("keyAlias")
                keyPassword = signingProps.getProperty("keyPassword")
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    flavorDimensions += "channel"
    productFlavors {
        // direct: APK from the panel's subscription page; self update from
        // the panel; the panel address is stamped into the APK
        create("direct") {
            dimension = "channel"
            buildConfigField("boolean", "SELF_UPDATE", "true")
        }
        // play: Google Play (AAB); updates through Play; no stamp (Play
        // re-signs), the panel comes from a pairing link/QR or is typed
        create("play") {
            dimension = "channel"
            buildConfigField("boolean", "SELF_UPDATE", "false")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        // compressed native libraries: the direct APK is a download over
        // slow links (Play splits per ABI from the AAB anyway)
        jniLibs { useLegacyPackaging = true }
        resources { excludes += "/META-INF/{AL2.0,LGPL2.1}" }
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        disable += "MissingTranslation"
    }

    testOptions { unitTests.isReturnDefaultValues = true }
}

dependencies {
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar"))))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.splashscreen)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.work.runtime)
    debugImplementation(libs.compose.ui.tooling)
    debugImplementation(libs.compose.ui.test.manifest)

    testImplementation(libs.junit)
    // the real org.json for JVM tests (android.jar has stubs only)
    testImplementation(libs.orgjson)
    androidTestImplementation(platform(libs.compose.bom))
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(libs.androidx.test.espresso)
    androidTestImplementation(libs.androidx.test.uiautomator)
    androidTestImplementation(libs.compose.ui.test.junit4)
}

// direct APKs: one universal APK for every phone, 64- and 32-bit ARM. x86_64
// only matters for emulators/Chromebooks and adds ~11 MB to a download that
// often runs over slow links. Play AABs keep every ABI (Play splits them).
androidComponents {
    onVariants(selector().withFlavor("channel" to "direct")) { v ->
        v.packaging.jniLibs.excludes.add("lib/x86_64/**")
        v.packaging.jniLibs.excludes.add("lib/x86/**")
    }
}
