package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.frontends.python.PythonBuildDetector
import de.fraunhofer.aisec.cpg.passes.Description
import de.fraunhofer.aisec.cpg.project.TargetEnvironment
import java.io.File
import java.security.MessageDigest
import java.util.Properties
import java.util.jar.JarFile
import kotlinx.serialization.Serializable

@Serializable
data class DependencyContextOptions(
    @Description("Build/project root. Relative dependency paths resolve here. Defaults to the nearest build manifest when this option object is supplied.")
    val projectRoot: String? = null,
    @Description("Dependency jars exported by the Java build. No build command is run by the server.")
    val javaClasspath: List<String> = emptyList(),
    @Description("Existing Maven/Gradle classpath export, separated by the host path separator or newlines.")
    val javaClasspathFile: String? = null,
    @Description("Additional Java source roots for type resolution; they do not add application source files to the graph.")
    val javaSourceRoots: List<String> = emptyList(),
    @Description("Existing project virtualenv or site-packages directory. Enables transitive Python import analysis; does not install packages.")
    val pythonEnvironment: String? = null,
    @Description("Use an existing .venv/venv/env/vendor environment found by CPG when no explicit Python environment is supplied.")
    val resolvePythonImports: Boolean = false,
)

@Serializable
data class DependencyFile(val path: String, val sha256: String)

@Serializable
data class JavaDependencyArtifact(
    val path: String,
    val sha256: String,
    val mavenCoordinates: List<String>,
    val implementationVersion: String?,
)

@Serializable
data class PythonDistribution(
    val name: String,
    val version: String,
    val metadataSha256: String,
    val recordSha256: String?,
)

@Serializable
data class DependencyContextReport(
    val projectRoot: String,
    val mode: String,
    val manifests: List<DependencyFile>,
    val javaClasspathExport: DependencyFile?,
    val javaArtifacts: List<JavaDependencyArtifact>,
    val javaSourceRoots: List<String>,
    val pythonIncludePaths: List<String>,
    val pythonDistributions: List<PythonDistribution>,
    val pythonDistributionsTruncated: Boolean,
    val notes: List<String>,
)

internal data class ResolvedDependencyContext(
    val report: DependencyContextReport,
    val javaClasspath: List<File>,
    val javaSourceRoots: List<File>,
    val pythonIncludePaths: List<File>,
)

private val manifestNames = listOf("pom.xml", "build.gradle.kts", "build.gradle", "settings.gradle.kts",
    "settings.gradle", "pyproject.toml", "requirements.txt", "uv.lock", "Pipfile.lock", "poetry.lock", "setup.cfg", "setup.py")

private fun nearestBuildRoot(start: File): File {
    var current = start.canonicalFile
    repeat(8) {
        if (manifestNames.any { File(current, it).isFile } || File(current, ".git").exists()) return current
        current = current.parentFile ?: return start.canonicalFile
    }
    return start.canonicalFile
}

internal fun dependencyProjectRoot(topLevel: File, options: DependencyContextOptions?): File =
    options?.projectRoot?.let(::File)?.canonicalFile
        ?: if (options != null) nearestBuildRoot(topLevel) else topLevel.canonicalFile

internal fun resolveDependencyContext(topLevel: File, options: DependencyContextOptions?): ResolvedDependencyContext {
    val root = dependencyProjectRoot(topLevel, options)
    require(root.isDirectory) { "Dependency project root is not a directory: $root" }
    fun resolve(path: String): File = File(path).let { if (it.isAbsolute) it else File(root, path) }.canonicalFile
    val manifests = manifestNames.map { File(root, it) }.filter { it.isFile }
        .map { DependencyFile(it.path, dependencySha256(it)) }
    val export = options?.javaClasspathFile?.let(::resolve)
    require(export == null || (export.isFile && export.length() <= 4_194_304)) { "Java classpath export is missing or larger than 4 MiB: $export" }
    val paths = options?.javaClasspath.orEmpty() + export?.readText()?.split(File.pathSeparatorChar, '\n', '\r')
        .orEmpty().map(String::trim).filter(String::isNotEmpty)
    require(paths.size <= 1000) { "At most 1000 classpath entries may be supplied" }
    val jars = paths.map(::resolve).distinct()
    jars.forEach { require(it.isFile && it.extension.lowercase() == "jar") { "Expected an existing classpath jar: $it" } }
    val roots = (options?.javaSourceRoots.orEmpty().map(::resolve) +
        listOfNotNull(File(root, "src/main/java").takeIf { options != null && it.isDirectory })).distinct()
    require(roots.size <= 100) { "At most 100 additional source roots may be supplied" }
    roots.forEach { require(it.isDirectory) { "Java source root is not a directory: $it" } }
    val notes = mutableListOf<String>()
    val pythonRequested = options?.resolvePythonImports == true || options?.pythonEnvironment != null
    val pythonPaths = if (pythonRequested) {
        val explicit = options.pythonEnvironment?.let(::resolve)
        require(explicit == null || explicit.isDirectory) { "Python environment is not a directory: $explicit" }
        // Reuse upstream detection. Never run uv/pip or change an environment during analysis.
        val detected = PythonBuildDetector(existingEnvironment = explicit?.toPath(), install = false)
            .detect(root.toPath(), TargetEnvironment())
        notes.addAll(detected?.notes.orEmpty())
        val found = detected?.includePaths.orEmpty().map { it.toFile().canonicalFile }
        require(explicit == null || found.isNotEmpty()) { "No site-packages found in explicit Python environment: $explicit" }
        found
    } else emptyList()
    if (jars.isEmpty()) notes.add("No exported Java dependency classpath supplied; external bodies and managed versions are not resolved by reading a build manifest.")
    if (!pythonRequested) notes.add("Project Python dependencies were not loaded. The JEP bridge environment is not treated as the project's environment.")
    else if (pythonPaths.isEmpty()) notes.add("No existing Python environment found; imports may remain inferred or unresolved.")
    val distributionDirs = pythonPaths.flatMap { it.listFiles().orEmpty().filter { dir -> dir.isDirectory && dir.name.endsWith(".dist-info") } }
        .sortedBy { it.path }
    val distributions = distributionDirs.take(500).mapNotNull { dir ->
        val metadata = File(dir, "METADATA")
        if (!metadata.isFile) return@mapNotNull null
        val header = metadata.useLines { lines -> lines.takeWhile { it.isNotEmpty() }.take(1000).toList() }
        val name = header.firstOrNull { it.startsWith("Name: ") }?.substringAfter(": ") ?: return@mapNotNull null
        val version = header.firstOrNull { it.startsWith("Version: ") }?.substringAfter(": ") ?: return@mapNotNull null
        PythonDistribution(name, version, dependencySha256(metadata),
            File(dir, "RECORD").takeIf { it.isFile }?.let(::dependencySha256))
    }
    val artifacts = jars.map { jar ->
        JarFile(jar).use { archive ->
            val coordinates = archive.entries().asSequence().filter { entry ->
                entry.name.startsWith("META-INF/maven/") && entry.name.endsWith("/pom.properties")
            }.mapNotNull { entry ->
                val properties = Properties().apply { archive.getInputStream(entry).use { load(it) } }
                val group = properties.getProperty("groupId") ?: return@mapNotNull null
                val artifact = properties.getProperty("artifactId") ?: return@mapNotNull null
                val version = properties.getProperty("version") ?: return@mapNotNull null
                "$group:$artifact:$version"
            }.sorted().toList()
            JavaDependencyArtifact(jar.path, dependencySha256(jar), coordinates,
                archive.manifest?.mainAttributes?.getValue("Implementation-Version"))
        }
    }
    val report = DependencyContextReport(root.path,
        if (jars.isEmpty() && roots.isEmpty() && pythonPaths.isEmpty()) "source_only" else "explicit_dependency_context",
        manifests, export?.let { DependencyFile(it.path, dependencySha256(it)) }, artifacts,
        roots.map(File::getPath), pythonPaths.map(File::getPath), distributions, distributionDirs.size > 500, notes)
    return ResolvedDependencyContext(report, jars, roots, pythonPaths)
}

internal fun dependencySha256(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { stream ->
        val buffer = ByteArray(65536)
        while (true) { val count = stream.read(buffer); if (count < 0) break; digest.update(buffer, 0, count) }
    }
    return digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
