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
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.3")
    testImplementation("org.json:json:20240303")
}

tasks.test {
    useJUnitPlatform()
    // Interop vectors from the Python core, see scripts/android_interop.py.
    System.getenv("SFE_PY_VECTORS")?.let { environment("SFE_PY_VECTORS", it) }
    System.getenv("SFE_ANDROID_VECTORS")?.let { environment("SFE_ANDROID_VECTORS", it) }
    maxHeapSize = "1g"
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = true
    }
}
