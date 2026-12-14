plugins {
    id("org.jetbrains.kotlin.jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    // Argon2id, scrypt, HKDF and PBKDF2. AES-GCM comes from the platform (javax.crypto).
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    // QR codes for room codes and key fingerprints: drawing them and reading camera frames.
    implementation("com.google.zxing:core:3.5.3")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.3")
    testImplementation("org.json:json:20240303")
}

tasks.test {
    useJUnitPlatform()
    // Interop vectors shared with the Python core, see scripts/web_interop.py.
    // When they're in play the tests read and write files outside Gradle's view,
    // so they must really run every time, never come from the build cache.
    val vectors = listOfNotNull(System.getenv("SFE_PY_VECTORS"), System.getenv("SFE_ANDROID_VECTORS"))
    System.getenv("SFE_PY_VECTORS")?.let { environment("SFE_PY_VECTORS", it) }
    System.getenv("SFE_ANDROID_VECTORS")?.let { environment("SFE_ANDROID_VECTORS", it) }
    // A running room relay for RoomInteropTest, see relay/README.md.
    System.getenv("SFE_ROOM_RELAY")?.let {
        environment("SFE_ROOM_RELAY", it)
        outputs.upToDateWhen { false }
    }
    if (vectors.isNotEmpty()) {
        outputs.upToDateWhen { false }
        outputs.cacheIf { false }
    }
    maxHeapSize = "1g"
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = true
    }
}
