package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import io.github.blindhacker99.codereason.analysis.CallGraphNavigator
import io.github.blindhacker99.codereason.analysis.EntryPoint
import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.RawFinding
import io.github.blindhacker99.codereason.analysis.traverseDataflow
import io.github.blindhacker99.codereason.analysis.QueryAssessment
import io.github.blindhacker99.codereason.analysis.invokedFunctions
import java.io.File
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Labels are handwritten from pinned source, separate from the scanner and CPG results. */
@Serializable
internal data class PrimitiveTaskResult(
    val id: String,
    val primitive: String,
    val expected: Boolean,
    val observed: Boolean?,
    val verdict: String,
    val detail: String,
    val durationMs: Double,
    val assessment: QueryAssessment? = null,
    val assessmentBytes: Int? = null,
)

@Serializable
private data class PrimitiveTaskManifest(
    val schemaVersion: Int,
    val javaRevision: String,
    val pythonRevision: String,
    val tasks: List<PrimitiveTaskLabel>,
)

@Serializable
private data class PrimitiveTaskLabel(
    val id: String,
    val language: String,
    val primitive: String,
    val source: PrimitiveTaskLocation,
    val target: PrimitiveTaskLocation? = null,
    val category: String? = null,
    val expected: Boolean,
)

@Serializable
private data class PrimitiveTaskLocation(
    val file: String,
    val line: Int,
    val anchor: String,
    val function: String? = null,
    val code: String? = null,
)

internal object OwaspPrimitiveTasks {
    private val json = Json { ignoreUnknownKeys = false }
    private val manifest: PrimitiveTaskManifest by lazy {
        val stream = requireNotNull(javaClass.classLoader.getResourceAsStream("benchmark/owasp-primitive-tasks.json")) {
            "Missing handwritten OWASP primitive task manifest"
        }
        json.decodeFromString<PrimitiveTaskManifest>(stream.bufferedReader().use { it.readText() }).also {
            require(it.schemaVersion == 1) { "Unsupported primitive task manifest version" }
            require(it.tasks.map(PrimitiveTaskLabel::id).distinct().size == it.tasks.size) { "Duplicate primitive task ID" }
            require(it.tasks.map(PrimitiveTaskLabel::primitive).toSet() ==
                setOf("entrypoint", "direct_call", "call_slice", "call_path", "dataflow", "evidence")) {
                "Manifest must cover all six primitives"
            }
        }
    }

    fun evaluate(
        root: File,
        language: String,
        revision: String,
        selectedFiles: List<File>,
        result: TranslationResult,
        entrypoints: List<EntryPoint>,
        findingsByCategory: Map<String, List<RawFinding>>,
    ): List<PrimitiveTaskResult> {
        require(revision == if (language == "java") manifest.javaRevision else manifest.pythonRevision) {
            "Primitive labels are not reviewed for $language revision $revision"
        }
        val selectedByName = selectedFiles.associateBy(File::getName)
        val tasks = manifest.tasks.filter { it.language == language }
        require(tasks.isNotEmpty()) { "No $language primitive labels" }
        val navigator = CallGraphNavigator(result)
        return tasks.map { task ->
            val started = System.nanoTime()
            // Validate the ground truth against the exact checked-out source, even when the
            // sampling limit excludes a case. A changed line is a setup error, not a score.
            validateAnchor(root, language, task.source)
            task.target?.let { validateAnchor(root, language, it) }
            val requiredFiles = listOfNotNull(task.source.file, task.target?.file)
            if (requiredFiles.any { it !in selectedByName }) {
                return@map task.outcome(null, "skipped", "case excluded by sampling limit", started)
            }
            when (task.primitive) {
                "entrypoint" -> {
                    val function = findFunction(result, task.source)
                    if (function == null) task.outcome(null, "unresolved", "function not uniquely resolved", started)
                    else task.outcome(entrypoints.any { it.functionId == function.id.toString() },
                        "observed", "HTTP entrypoint classification", started)
                }
                "direct_call", "call_slice", "call_path" -> {
                    val source = findFunction(result, task.source)
                    val target = task.target?.let { findFunction(result, it) }
                    if (source == null || target == null) {
                        task.outcome(null, "unresolved", "function not uniquely resolved", started)
                    } else when (task.primitive) {
                        "direct_call" -> task.outcome(target in source.invokedFunctions, "observed",
                            "direct CPG call edge", started)
                        "call_slice" -> {
                            val slice = navigator.slice(source, "forward", 3, 500, target)
                            val found = slice.nodes.any { it.function.nodeId == target.id.toString() }
                            val status = if (!found && slice.assessment?.outcome == "unknown") "unresolved" else "observed"
                            task.outcome(found, status,
                                "slice nodes=${slice.nodes.size}; truncated=${slice.truncated}; gaps=${slice.unresolvedCalls.size}", started, slice.assessment)
                        }
                        else -> {
                            val paths = navigator.paths(listOf(source), target, 3, 10, 1000)
                            val found = paths.paths.isNotEmpty()
                            val status = if (!found && paths.status == "incomplete") "unresolved" else "observed"
                            task.outcome(found, status,
                                "path status=${paths.status}; truncated=${paths.truncated}; gaps=${paths.unresolvedCalls.size}", started, paths.assessment)
                        }
                    }
                }
                "dataflow" -> {
                    val source = findCall(result, task.source)
                    val target = task.target?.let { findCall(result, it) }
                    if (source == null || target == null) {
                        task.outcome(null, "unresolved", "call node not uniquely resolved", started)
                    } else {
                        val walk = traverseDataflow(source, "forward", 10_000, result, target)
                        val found = target in walk.reachable
                        val status = if (!found && walk.assessment?.outcome == "unknown") "unresolved" else "observed"
                        task.outcome(found, status,
                            "DFG nodes=${walk.reachable.size}; truncated=${walk.truncated}; gaps=${walk.stoppedAt.size}; inferred-context transitions rejected=${walk.inferredContextTransitionsSuppressed}", started, walk.assessment)
                    }
                }
                "evidence" -> {
                    val target = requireNotNull(task.target)
                    val findings = findingsByCategory.getValue(requireNotNull(task.category))
                        .filter { !it.sanitized && matches(it.source.node.location?.artifactLocation?.fileName,
                            it.source.node.location?.region?.startLine, task.source) &&
                            matches(it.sink.node.location?.artifactLocation?.fileName,
                                it.sink.node.location?.region?.startLine, target) }
                    val faithful = findings.map { EvidenceChainBuilder().buildChain(it) }.firstOrNull { chain ->
                        chain.reachable && chain.steps.size >= 2 &&
                            chain.steps.zipWithNext().all { (step, _) -> step.edgeToNext?.observed == true } &&
                            chain.steps.first().line == task.source.line &&
                            chain.steps.last().line == target.line &&
                            chain.steps.none { step ->
                                val file = File(step.file.orEmpty()).name
                                file.startsWith("BenchmarkTest") && file != task.source.file
                            }
                    }
                    task.outcome(faithful != null, "observed",
                        "matching findings=${findings.size}; faithful chain=${faithful != null}", started)
                }
                else -> error("Unrecognized primitive: ${task.primitive}")
            }
        }
    }

    private fun validateAnchor(root: File, language: String, location: PrimitiveTaskLocation) {
        val path = if (language == "java")
            "src/main/java/org/owasp/benchmark/testcode/${location.file}" else "testcode/${location.file}"
        val file = File(root, path)
        require(file.isFile) { "Missing primitive label source: $file" }
        val lines = file.readLines()
        require(location.line in 1..lines.size && location.anchor in lines[location.line - 1]) {
            "Stale primitive label at $path:${location.line}; expected '${location.anchor}'"
        }
    }

    private fun findFunction(result: TranslationResult, location: PrimitiveTaskLocation): Function? =
        result.functions.filter { function ->
            File(function.location?.artifactLocation?.fileName.orEmpty()).name == location.file &&
                function.name.localName == location.function
        }.singleOrNull()

    private fun findCall(result: TranslationResult, location: PrimitiveTaskLocation): Call? =
        result.nodes.filterIsInstance<Call>().filter { node ->
            matches(node.location?.artifactLocation?.fileName, node.location?.region?.startLine, location) &&
                location.code.orEmpty() in node.code.orEmpty()
        }.singleOrNull()

    private fun matches(file: String?, line: Int?, location: PrimitiveTaskLocation): Boolean =
        File(file.orEmpty()).name == location.file && line == location.line

    private fun PrimitiveTaskLabel.outcome(
        observed: Boolean?,
        status: String,
        detail: String,
        started: Long,
        assessment: QueryAssessment? = null,
    ): PrimitiveTaskResult {
        val verdict = when {
            status == "skipped" -> "skipped"
            status == "unresolved" || observed == null -> "unresolved"
            expected && observed -> "tp"
            expected -> "fn"
            observed -> "fp"
            else -> "tn"
        }
        return PrimitiveTaskResult(id, primitive, expected, observed, verdict, detail,
            (System.nanoTime() - started) / 1_000_000.0, assessment,
            assessment?.let { json.encodeToString(it).toByteArray(Charsets.UTF_8).size })
    }
}
