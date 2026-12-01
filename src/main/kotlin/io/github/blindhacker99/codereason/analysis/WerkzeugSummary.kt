package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import io.github.blindhacker99.codereason.model.AnalysisGap
import java.io.File
import kotlinx.serialization.Serializable

@Serializable
data class LibraryModelApplication(
    val modelId: String,
    val modelVersion: String,
    val libraryVersion: String?,
    val edgesAdded: Int,
    val matchedCalls: Int,
    val skipped: List<AnalysisGap>,
    val skippedTruncated: Boolean = false,
    val moduleSources: List<DependencyFile> = emptyList(),
)

/** A content-dependence shortcut over the installed, version-checked cryptographic implementation. */
fun addWerkzeugPasswordHashSummary(result: TranslationResult, dependencies: DependencyContextReport): LibraryModelApplication {
    val version = dependencies.pythonDistributions.singleOrNull { it.name.equals("werkzeug", true) }?.version
    val supported = version == "3.1.9"
    val securityFiles = dependencies.pythonIncludePaths.map { File(it, "werkzeug/security.py").absoluteFile.normalize().path }.toSet()
    var matched = 0
    var added = 0
    val skipped = mutableListOf<AnalysisGap>()
    for (call in result.calls) {
        // A same-named local helper or an unresolved import is not the installed library model.
        if (call.invokes.none { it.location?.artifactLocation?.sourcePath in securityFiles && it.name.localName == "generate_password_hash" }) continue
        matched++
        if (!supported) {
            skipped.add(gapAt(call, "UNSUPPORTED_WERKZEUG_MODEL_VERSION"))
            continue
        }
        val namedPassword = call.argumentEdges.filter { it.name == "password" }
        val positional = call.argumentEdges.filter { it.name == null }
        val password = when {
            namedPassword.size == 1 && positional.isEmpty() -> namedPassword.single().end
            namedPassword.isEmpty() && positional.isNotEmpty() -> positional.first().end
            else -> null
        }
        if (password == null || password.code?.trimStart()?.startsWith("*") == true) {
            skipped.add(gapAt(call, "UNSUPPORTED_WERKZEUG_PASSWORD_ARGUMENT"))
            continue
        }
        if (call in password.nextDFG) continue
        val edge = Dataflow(password, call, FullDataflowGranularity, false)
        edge.labels = setOf("code-reason:werkzeug-password-hash-content", "code-reason:library-version:werkzeug:$version")
        password.nextDFGEdges.add(edge)
        added++
    }
    return LibraryModelApplication("werkzeug-password-hash-content", "1", version, added, matched, skipped.take(100), skipped.size > 100,
        securityFiles.map(::File).filter { it.isFile }.map { DependencyFile(it.path, dependencySha256(it)) })
}
