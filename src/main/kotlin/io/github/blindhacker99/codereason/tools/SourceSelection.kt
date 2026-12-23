package io.github.blindhacker99.codereason.tools

import com.github.javaparser.JavaParser
import com.github.javaparser.ParserConfiguration
import java.io.File
import kotlinx.serialization.Serializable

@Serializable
data class SourceSelectionReport(
    val requestedPath: String,
    val selectedRoots: List<String>,
    val filesSelected: Int,
    val sampleFiles: List<String>,
    val sampleTruncated: Boolean,
    val excludedDirectoryNames: List<String>,
    val javaPackageRoots: List<String>,
    val notes: List<String>,
)

internal data class SelectedSources(val files: List<File>, val report: SourceSelectionReport)

internal val generatedDirectories = setOf(".git", ".gradle", "build", "target", "node_modules", ".venv", "venv", "__pycache__")
internal val nonProductionDirectories = setOf("test", "tests", "example", "examples", "generated", "generated-sources", "docs")

/** File selection only. This does not build a graph or infer semantic edges. */
internal fun selectSources(root: File, languages: List<String>?, sourceRoots: List<String>?,
    includeNonProduction: Boolean, environment: File? = null): SelectedSources {
    require(root.exists()) { "Path does not exist: $root. Check the server's filesystem, then choose a production source root." }
    require(languages == null || (languages.isNotEmpty() && languages.all { it.lowercase() in setOf("java", "python") })) {
        "languages must be a nonempty subset of java, python (or omitted for auto-detect)"
    }
    val base = (if (root.isDirectory) root else root.parentFile).canonicalFile
    require(sourceRoots == null || (root.isDirectory && sourceRoots.isNotEmpty())) { "sourceRoots requires a directory path and at least one root" }
    val roots = sourceRoots?.map { path -> File(path).let { if (it.isAbsolute) it else File(base, path) }.canonicalFile }
        ?: listOf(root.canonicalFile)
    roots.forEach {
        require(it.exists() && it.toPath().startsWith(base.toPath())) { "Source root must exist inside path: $it" }
    }
    val files = roots.flatMap { collectAnalyzableFiles(it, languages, environment, includeNonProduction) }
        .distinctBy { it.canonicalPath }.sortedBy { it.path }
    require(files.isNotEmpty()) { "No Java/Python sources selected. Choose a production source root, check languages, or set includeNonProduction=true for intentional test/example analysis." }
    val parser = JavaParser(ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.BLEEDING_EDGE))
    val javaRoots = files.filter { it.extension == "java" }.mapNotNull { file ->
        // Parse package metadata rather than guessing from strings in comments.
        val unit = parser.parse(file).result.orElse(null) ?: return@mapNotNull null
        val parts = unit.packageDeclaration.orElse(null)?.nameAsString?.split('.') ?: return@mapNotNull file.parentFile.canonicalPath
        var directory = file.parentFile.canonicalFile
        for (part in parts.asReversed()) {
            if (directory.name != part) return@mapNotNull null
            directory = directory.parentFile ?: return@mapNotNull null
        }
        directory.path
    }.distinct().sorted()
    val notes = buildList {
        if (javaRoots.any { packageRoot -> roots.none { selected ->
                File(packageRoot).toPath().startsWith((if (selected.isDirectory) selected else selected.parentFile).toPath())
            } })
            add("JAVA_ROOT_TOO_DEEP: select the parent source root containing the package directories; suggested roots: ${javaRoots.joinToString()}")
        if (javaRoots.size > 1)
            add("MULTIPLE_JAVA_ROOTS: prefer one production module per analysis, or explicitly select related roots with dependencyContext.javaSourceRoots.")
        add("Selection does not prove graph coverage or dependency resolution. Index once, then inspect coverage and query gaps.")
    }
    return SelectedSources(files, SourceSelectionReport(root.canonicalPath, roots.map { it.path }, files.size,
        files.take(20).map { it.path }, files.size > 20,
        (generatedDirectories + if (includeNonProduction) emptySet() else nonProductionDirectories).sorted(), javaRoots, notes))
}

private fun isAnalyzableFile(file: File, languages: List<String>?): Boolean =
    when (file.extension.lowercase()) {
        "java" -> languages == null || languages.any { it.equals("java", true) }
        "py" -> languages == null || languages.any { it.equals("python", true) }
        else -> false
    }

/** Explicit file/root selection wins over directory-name defaults; descendants are filtered. */
internal fun collectAnalyzableFiles(root: File, languages: List<String>?, environment: File? = null,
    includeNonProduction: Boolean = false): List<File> {
    if (!root.isDirectory) return listOf(root).filter { isAnalyzableFile(it, languages) }
    val skipped = generatedDirectories + if (includeNonProduction) emptySet() else nonProductionDirectories
    val canonicalRoot = root.canonicalFile.toPath()
    return root.walkTopDown().onEnter { directory ->
        directory.canonicalFile.toPath().startsWith(canonicalRoot) && (directory == root ||
            (directory.name !in skipped && !File(directory, "pyvenv.cfg").isFile &&
                directory.canonicalFile != environment && !directory.name.endsWith(".dist-info") &&
                !(directory.name == "vendor" && directory.listFiles().orEmpty().any { it.name.endsWith(".dist-info") })))
    }.filter { it.isFile && it.canonicalFile.toPath().startsWith(canonicalRoot) && isAnalyzableFile(it, languages) }.toList()
}
