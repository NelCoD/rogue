plugins {
    id("com.android.application")
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "local.rogue.betty"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "local.rogue.betty"
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".dev"
        }
        release {
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
}

// Build the same service package as the desktop targets with the Android
// adapter selected by GOOS. Only the requested ABIs enter this build.
val goTargets = mapOf(
    "android-arm64" to Triple("arm64-v8a", "arm64", "aarch64-linux-android"),
    "android-arm" to Triple("armeabi-v7a", "arm", "armv7a-linux-androideabi"),
    "android-x64" to Triple("x86_64", "amd64", "x86_64-linux-android")
)
val targets = providers.gradleProperty("target-platform").orNull?.split(",") ?: goTargets.keys
val go = providers.environmentVariable("BETTY_GO").getOrElse("go")
val ndk = androidComponents.sdkComponents.ndkDirectory
val service = file("../../service")
val repo = service.resolve("../../..").canonicalFile
for (target in targets) {
    val (abi, arch, triple) = goTargets.getValue(target)
    val output = layout.buildDirectory.dir("generated/betty/$arch")
    val lib = output.get().file("$abi/libbetty.so").asFile
    val compile = tasks.register<Exec>("buildBetty_$arch") {
        workingDir(service)
        inputs.files(listOf("client/core", "client/sshtransport", "client/betty/service", "journal")
            .map { fileTree(repo.resolve(it)) { include("*.go", "*.c", "*.h", "go.mod", "go.sum") } })
        inputs.property("ndk", flutter.ndkVersion)
        inputs.property("go", go)
        outputs.file(lib)
        environment("CGO_ENABLED", "1")
        environment("GOOS", "android")
        environment("GOARCH", arch)
        doFirst {
            val host = ndk.get().dir("toolchains/llvm/prebuilt").asFile.listFiles()!!.single { it.isDirectory }
            val clang = host.resolve("bin/${triple}24-clang")
            // Go parses CC as a command line, including paths with spaces.
            environment("CC", "\"${clang.absolutePath}\"")
            lib.parentFile.mkdirs()
        }
        commandLine(go, "build", "-mod=readonly", "-trimpath", "-buildmode=c-shared",
            "-ldflags=-s -w", "-o", lib.absolutePath, ".")
    }
    android.sourceSets.getByName("main").jniLibs.srcDir(output.get().asFile)
    tasks.named("preBuild").configure { dependsOn(compile) }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}
