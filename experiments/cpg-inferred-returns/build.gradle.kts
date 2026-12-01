plugins {
    kotlin("jvm") version "2.3.0"
    application
}
repositories { mavenCentral() }
java { toolchain { languageVersion.set(JavaLanguageVersion.of(21)) } }
val cpgVersion = providers.gradleProperty("cpgVersion").getOrElse("11.0.5")
dependencies {
    implementation("de.fraunhofer.aisec:cpg-core:$cpgVersion")
    implementation("de.fraunhofer.aisec:cpg-analysis:$cpgVersion")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.10.0")
    runtimeOnly("de.fraunhofer.aisec:cpg-language-java:$cpgVersion")
    runtimeOnly("de.fraunhofer.aisec:cpg-language-python:$cpgVersion")
}
application {
    mainClass.set("MainKt")
    applicationDefaultJvmArgs = listOf("-Xmx2g", "-Xss32m")
}
tasks.named<JavaExec>("run") {
    environment("CPG_REPRO_VERSION", cpgVersion)
    environment("CPG_REPRO_ROOT", projectDir.absolutePath)
    environment("CPG_REPRO_OUTPUT", providers.gradleProperty("reproOutput").getOrElse("build/report-$cpgVersion.json"))
    jvmArgs("-Djava.library.path=" + providers.environmentVariable("JEP_LIBRARY_PATH").getOrElse(""))
}
