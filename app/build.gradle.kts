import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing lives outside the project/repository (never committed).
// Override with BDALLNET_SIGNING_DIR or BDALLNET_SIGNING_PROPERTIES if needed.
val signingDir = System.getenv("BDALLNET_SIGNING_DIR")?.takeIf { it.isNotBlank() }?.let { file(it) }
    ?: File(System.getenv("HOME") ?: System.getProperty("user.home"), "bd-all-net-signing")
val signingPropsFile = System.getenv("BDALLNET_SIGNING_PROPERTIES")?.takeIf { it.isNotBlank() }?.let { file(it) }
    ?: File(signingDir, "signing.properties")
val signingProps = Properties().also { props ->
    if (signingPropsFile.isFile) signingPropsFile.inputStream().use { props.load(it) }
}
val signingStoreFile: File? = if (signingPropsFile.isFile) {
    signingProps.getProperty("storeFile")?.takeIf { it.isNotBlank() }?.let { raw ->
        val candidate = File(raw)
        if (candidate.isAbsolute) candidate else File(signingPropsFile.parentFile, raw)
    }
} else null
val hasReleaseSigning = signingPropsFile.isFile &&
    signingStoreFile?.isFile == true &&
    !signingProps.getProperty("storePassword").isNullOrBlank() &&
    !signingProps.getProperty("keyPassword").isNullOrBlank() &&
    !signingProps.getProperty("keyAlias").isNullOrBlank()

val appVersionCode = (project.findProperty("versionCode") as String?)?.trim()?.toIntOrNull()?.takeIf { it > 0 } ?: 1
val appVersionName = (project.findProperty("versionName") as String?)?.trim()?.takeIf { it.isNotBlank() } ?: "1.0.0"
val updateManifestUrl = (project.findProperty("updateManifestUrl") as String?)?.trim()?.takeIf { it.isNotBlank() }
    ?: "https://github.com/rasel0244/bd-all-net/releases/latest/download/latest.json"

android {
    namespace = "com.bdallnet.vpn"
    compileSdk = 35

    // The shipped cores (Xray, dnstt) are 32-bit and 64-bit ARM binaries.
    defaultConfig {
        applicationId = "com.bdallnet.vpn"
        minSdk = 28
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName
        buildConfigField("String", "CORE_VERSION", "\"Xray 26.12.22 / dnstt / HC\"")
        buildConfigField("String", "UPDATE_MANIFEST_URL", "\"${updateManifestUrl.replace("\\", "\\\\").replace("\"", "\\\"")}\"")
        ndk {
            abiFilters += listOf("armeabi-v7a", "arm64-v8a")
        }
    }

    signingConfigs {
        create("release") {
            if (hasReleaseSigning) {
                storeFile = signingStoreFile
                storePassword = signingProps.getProperty("storePassword")
                keyAlias = signingProps.getProperty("keyAlias")
                keyPassword = signingProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = false
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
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

    packaging {
        jniLibs {
            // The VPN cores (Xray, dnstt) are executed from nativeLibraryDir,
            // so they must be extracted on install.
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1,LICENSE*,NOTICE*,DEPENDENCIES*,README*}"
            excludes += "/META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }

    androidResources {
        noCompress += listOf("dat", "json")
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.09.02"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.6")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.6")

    implementation("com.hierynomus:sshj:0.38.0")
    implementation("org.slf4j:slf4j-nop:1.7.36")

    // Pure JVM cache-policy tests run offline using the JUnit jars bundled
    // with the Gradle distribution (no new network dependency).
    val gradleLib = File(gradle.gradleHomeDir, "lib")
    testImplementation(files(File(gradleLib, "junit-4.13.2.jar"), File(gradleLib, "hamcrest-core-1.3.jar")))
}

val verifyReleaseSigning = tasks.register("verifyReleaseSigning") {
    doLast {
        val problems = mutableListOf<String>()
        if (!signingPropsFile.isFile) {
            problems += "missing signing properties: ${signingPropsFile.absolutePath}"
        }
        if (signingStoreFile == null || !signingStoreFile.isFile) {
            problems += "missing release keystore: ${signingStoreFile?.absolutePath ?: "(storeFile not set)"}"
        } else {
            val repo = rootProject.projectDir.canonicalFile
            val key = signingStoreFile.canonicalFile
            if (key.path == repo.path || key.path.startsWith(repo.path + File.separator)) {
                problems += "release keystore must be stored outside the project/repository"
            }
        }
        for (key in listOf("storePassword", "keyPassword", "keyAlias")) {
            if (signingProps.getProperty(key).isNullOrBlank()) problems += "missing property $key"
        }
        if (signingProps.getProperty("keyAlias") != "bdallnet") {
            problems += "keyAlias must be bdallnet"
        }
        if (problems.isNotEmpty()) {
            throw GradleException("Release signing is not configured securely: " + problems.joinToString("; "))
        }
    }
}
tasks.matching { it.name == "assembleRelease" || it.name == "bundleRelease" || it.name == "packageRelease" }.configureEach {
    dependsOn(verifyReleaseSigning)
}
