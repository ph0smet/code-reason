plugins {
    kotlin("jvm") version "2.3.0"
    kotlin("plugin.serialization") version "2.3.0"
    application
}

group = "io.github.blindhacker99.codereason"
version = "0.1.0"

application {
    mainClass.set("io.github.blindhacker99.codereason.ApplicationKt")
    applicationDefaultJvmArgs = listOf("-Xss515m", "-Xmx8g")
}

repositories {
    mavenCentral()
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

kotlin {
    compilerOptions {
        freeCompilerArgs = listOf(
            "-opt-in=kotlin.RequiresOptIn",
            "-opt-in=kotlin.uuid.ExperimentalUuidApi",
        )
    }
}

// Immutable CPG release; benchmark reports retain the resolved jar hash for auditability.
val cpgVersion = "11.0.6"

dependencies {
    // CPG
    implementation("de.fraunhofer.aisec:cpg-core:$cpgVersion")
    implementation("de.fraunhofer.aisec:cpg-analysis:$cpgVersion")
    implementation("de.fraunhofer.aisec:cpg-concepts:$cpgVersion")
    implementation("de.fraunhofer.aisec:cpg-language-java:$cpgVersion")
    implementation("de.fraunhofer.aisec:cpg-language-python:$cpgVersion")

    // JavaFrontendConfiguration exposes JavaParser AST types in its public frontend type.
    compileOnly("com.github.javaparser:javaparser-core:3.28.1")

    // MCP SDK
    implementation("io.modelcontextprotocol:kotlin-sdk:0.9.0")

    // Ktor (for SSE/HTTP transport)
    implementation("io.ktor:ktor-server-cio:3.4.0")
    implementation("io.ktor:ktor-serialization-kotlinx-json:3.4.0")

    // CLI
    implementation("info.picocli:picocli:4.7.0")
    annotationProcessor("info.picocli:picocli-codegen:4.7.0")

    // Serialization
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.10.0")

    // Logging
    implementation("org.apache.logging.log4j:log4j-slf4j2-impl:2.25.3")

    // Testing
    testImplementation(kotlin("test"))
}

val jepLibraryPath = providers.gradleProperty("jepLibraryPath")
    .orElse(providers.environmentVariable("JEP_LIBRARY_PATH"))

tasks.test {
    inputs.dir("experiments/cpg-inferred-returns/fixtures")
    useJUnitPlatform()
    exclude("**/LabeledBenchmarkTest.class")
    exclude("**/OwaspRepositoryBenchmarkTest.class")
    exclude("**/RealAppBenchmarkTest.class")
    exclude("**/HardSemanticsBenchmarkTest.class")
    maxHeapSize = "4g"
    jepLibraryPath.orNull?.let { jvmArgs("-Djava.library.path=$it") }
}

tasks.register<Test>("hardSemanticsBenchmark") {
    description = "Measure focused dispatch, callback, reflection and alias cases"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform()
    include("**/HardSemanticsBenchmarkTest.class")
    maxHeapSize = "4g"
    jepLibraryPath.orNull?.let { jvmArgs("-Djava.library.path=$it") }
    outputs.upToDateWhen { false }
}

tasks.register<Test>("realAppBenchmark") {
    description = "Measure pinned Spring PetClinic, Flaskr and FastAPI application tasks"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform()
    include("**/RealAppBenchmarkTest.class")
    maxHeapSize = "4g"
    testLogging.exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    jepLibraryPath.orNull?.let { jvmArgs("-Djava.library.path=$it") }
    systemProperty("realAppBenchmark.root", providers.gradleProperty("realAppBenchmarkRoot")
        .orElse(layout.buildDirectory.dir("real-app-benchmarks").map { it.asFile.absolutePath }).get())
    systemProperty("realAppBenchmark.output", providers.gradleProperty("realAppBenchmarkOutput")
        .orElse(layout.buildDirectory.file("reports/real-app-benchmark/results.json").map { it.asFile.absolutePath }).get())
    providers.gradleProperty("realAppJavaClasspath").orNull?.let { systemProperty("realAppBenchmark.javaClasspathFile", it) }
    providers.gradleProperty("realAppPythonEnvironment").orNull?.let { systemProperty("realAppBenchmark.pythonEnvironment", it) }
    systemProperty("realAppBenchmark.requireModels", providers.gradleProperty("realAppRequireModels").getOrElse("false"))
    outputs.upToDateWhen { false }
}

tasks.register<Test>("owaspBenchmark") {
    description = "Measure pinned OWASP Java and Python repository cases"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform()
    include("**/OwaspRepositoryBenchmarkTest.class")
    maxHeapSize = "4g"
    jepLibraryPath.orNull?.let { jvmArgs("-Djava.library.path=$it") }
    systemProperty("owaspBenchmark.root", providers.gradleProperty("owaspBenchmarkRoot")
        .orElse(layout.buildDirectory.dir("owasp-benchmarks").map { it.asFile.absolutePath }).get())
    systemProperty("owaspBenchmark.perLabel", providers.gradleProperty("owaspBenchmarkPerLabel").orElse("5").get())
    systemProperty("owaspBenchmark.output", providers.gradleProperty("owaspBenchmarkOutput")
        .orElse(layout.buildDirectory.file("reports/owasp-benchmark/results.json").map { it.asFile.absolutePath }).get())
    outputs.upToDateWhen { false }
}

tasks.register<Test>("benchmark") {
    description = "Run labeled Java and Python correctness and latency benchmark"
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform()
    include("**/LabeledBenchmarkTest.class")
    maxHeapSize = "4g"
    jepLibraryPath.orNull?.let { jvmArgs("-Djava.library.path=$it") }
    systemProperty(
        "benchmark.output",
        providers.gradleProperty("benchmarkOutput")
            .orElse(layout.buildDirectory.file("reports/benchmark/results.json").map { it.asFile.absolutePath })
            .get(),
    )
    outputs.upToDateWhen { false }
}
