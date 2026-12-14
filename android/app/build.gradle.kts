plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing comes from environment variables (see android/README.md).
// Without them the release APK is signed with the build machine's debug key.
val keystoreFile = System.getenv("SFE_KEYSTORE_FILE")?.takeIf { it.isNotBlank() && file(it).exists() }

// One version for every app: the VERSION file at the top of the repo, which the release
// build fills in from the release tag (scripts/version.py). Shown in Settings > About.
val sfeVersion = rootProject.file("../VERSION").readText().trim().also {
    require(Regex("""\d+\.\d+\.\d+""").matches(it)) { "VERSION holds '$it', not a version like 2.1.0" }
}

// The version code follows the version (MAJOR*10000 + MINOR*100 + PATCH, 20100 for 2.1.0),
// so an update always counts higher. Codes before 2.1.0 were the CI run number (26 at most),
// so codes must stay at 10000 or above. scripts/version.py has the same rule.
val sfeVersionCode = sfeVersion.split(".").map { it.toInt() }.let { (major, minor, patch) ->
    require(minor < 100 && patch < 100) { "MINOR and PATCH must be 0-99 for the version code, got $sfeVersion" }
    major * 10000 + minor * 100 + patch
}.also { require(it >= 10000) { "Version code $it is below 10000, the lowest allowed" } }

android {
    namespace = "io.github.dazedcoder1.sfe"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.dazedcoder1.sfe"
        minSdk = 26
        targetSdk = 35
        versionCode = sfeVersionCode
        versionName = sfeVersion
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // The room server this build uses (see relay/README.md). Empty: set one in Settings.
        // The sfeRelayUrl Gradle property works too, for builders that can't set variables (F-Droid).
        val relay = (System.getenv("SFE_RELAY_URL") ?: providers.gradleProperty("sfeRelayUrl").orNull ?: "")
            .trim().replace("\"", "")
        buildConfigField("String", "SFE_RELAY_URL", "\"$relay\"")
    }

    signingConfigs {
        if (keystoreFile != null) {
            create("release") {
                storeFile = file(keystoreFile)
                storePassword = System.getenv("SFE_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("SFE_KEY_ALIAS")?.trim()?.ifEmpty { null } ?: "sfe"
                keyPassword = System.getenv("SFE_KEY_PASSWORD") ?: System.getenv("SFE_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = if (keystoreFile != null) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }

    packaging {
        resources {
            excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF", "/META-INF/{AL2.0,LGPL2.1}")
        }
    }
}

dependencies {
    implementation(project(":core"))

    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    // WebSockets to the room server, for sending files by room code.
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    // The camera, only for scanning QR codes of room codes and key fingerprints (ZXing reads them, in :core).
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")
    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    androidTestImplementation(composeBom)
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
}
