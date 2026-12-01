package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.TranslationManager
import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import io.github.blindhacker99.codereason.analysis.CallGraphNavigator
import io.github.blindhacker99.codereason.analysis.EntryPointFinder
import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.RawFinding
import io.github.blindhacker99.codereason.analysis.TaintAnalyzer
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import io.github.blindhacker99.codereason.analysis.traverseDataflow
import io.github.blindhacker99.codereason.analysis.sourcePath
import io.github.blindhacker99.codereason.analysis.QueryAssessment
import io.github.blindhacker99.codereason.analysis.DependencyContextOptions
import io.github.blindhacker99.codereason.analysis.DependencyContextReport
import io.github.blindhacker99.codereason.analysis.LibraryModelApplication
import io.github.blindhacker99.codereason.analysis.invokedFunctions
import de.fraunhofer.aisec.cpg.graph.types.UnknownType
import de.fraunhofer.aisec.cpg.graph.types.AutoType
import de.fraunhofer.aisec.cpg.graph.types.DynamicType
import io.github.blindhacker99.codereason.catalog.python.PythonSqliCatalog
import io.github.blindhacker99.codereason.model.CatalogCoverage
import io.github.blindhacker99.codereason.tools.traceAndBuildChain
import java.io.File
import java.lang.management.ManagementFactory
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals

@Serializable
private data class RealAppTaskManifest(
    val schemaVersion: Int,
    val petclinicRevision: String,
    val flaskRevision: String,
    val fullstackRevision: String,
    val tasks: List<RealAppTaskLabel>,
)

@Serializable
private data class RealAppTaskLabel(
    val id: String,
    val repository: String,
    val primitive: String,
    val source: RealAppLocation,
    val target: RealAppLocation? = null,
    val expected: Boolean,
    val route: String? = null,
    val httpMethod: String? = null,
)

@Serializable
private data class RealAppLocation(
    val file: String,
    val line: Int,
    val anchor: String,
    val function: String? = null,
    val parameter: String? = null,
    val code: String? = null,
    val nodeType: String? = null,
    val call: String? = null,
    val argumentIndex: Int? = null,
)

@Serializable
private data class RealAppRepositoryResult(
    val name: String,
    val revision: String,
    val sourceFiles: Int,
    val nodes: Int,
    val calls: Int,
    val callsWithConcreteTarget: Int,
    val callsWithInferredTargetOnly: Int,
    val callsWithNoTarget: Int,
    val httpEntrypoints: Int,
    val analysisMs: Double,
    val sqliScanMs: Double?,
    val sqliSourceCandidates: Int?,
    val sqliSinkCandidates: Int?,
    val heapAfterAnalysisBytes: Long,
    val tasks: List<PrimitiveTaskResult>,
    val callsWithKnownReturnType: Int,
    val returnTypeKinds: Map<String, Int>,
    val translationUnits: Int,
    val dependencyContext: DependencyContextReport,
    val libraryModels: List<LibraryModelApplication>,
    val labelReviewSha256: String? = null,
)

@Serializable
private data class RealAppReport(
    val schemaVersion: Int,
    val javaVersion: String,
    val cpgCoreSha256: String,
    val repositories: List<RealAppRepositoryResult>,
)

/** Opt-in evaluation on pinned application source; labels are reviewed from those files. */
class RealAppBenchmarkTest {
    private val json = Json { prettyPrint = true }

    @Test
    fun benchmarkPinnedApplications() {
        val root = File(System.getProperty("realAppBenchmark.root", "build/real-app-benchmarks")).canonicalFile
        val manifest = javaClass.classLoader.getResourceAsStream("benchmark/real-app-tasks.json")
            ?.bufferedReader()?.use { json.decodeFromString<RealAppTaskManifest>(it.readText()) }
            ?: error("Missing real application task manifest")
        require(manifest.schemaVersion == 1 && manifest.tasks.map { it.id }.distinct().size == manifest.tasks.size)
        val repositories = listOf(
            runRepository(root, "petclinic", manifest.petclinicRevision, "src/main/java", "java", manifest.tasks),
            runRepository(root, "flask", manifest.flaskRevision, "examples/tutorial/flaskr", "py", manifest.tasks),
            runRepository(root, "fullstack", manifest.fullstackRevision, "backend/app", "py", manifest.tasks),
        )
        val cpgJar = File(TranslationManager::class.java.protectionDomain.codeSource.location.toURI())
        val report = RealAppReport(1, System.getProperty("java.version"), sha256(cpgJar), repositories)
        val output = File(System.getProperty("realAppBenchmark.output", "build/reports/real-app-benchmark/results.json"))
        output.parentFile.mkdirs()
        output.writeText(json.encodeToString(report) + "\n")
        File(output.parentFile, "results.md").writeText(markdown(report))
        println("Real application task report: ${output.absolutePath}")
    }

    private fun runRepository(
        root: File,
        name: String,
        revision: String,
        sourcePath: String,
        extension: String,
        allTasks: List<RealAppTaskLabel>,
    ): RealAppRepositoryResult {
        val repo = File(root, name)
        require(repo.isDirectory) { "Missing $repo; run scripts/fetch-real-app-benchmarks.sh" }
        val actual = ProcessBuilder("git", "-C", repo.path, "rev-parse", "HEAD")
            .redirectErrorStream(true).start().let { process ->
                val output = process.inputStream.bufferedReader().readText().trim()
                require(process.waitFor() == 0) { "Cannot verify $repo: $output" }
                output
            }
        assertEquals(revision, actual, "Pinned application revision changed: $repo")
        val sourceRoot = File(repo, sourcePath)
        val files = sourceRoot.walkTopDown().filter { it.isFile && it.extension == extension }
            .sortedBy { it.path }.toList()
        require(files.isNotEmpty()) { "No $extension source under $sourceRoot" }
        val tasks = allTasks.filter { it.repository == name }
        require(tasks.map { it.primitive }.toSet().containsAll(
            setOf("entrypoint", "direct_call", "call_slice", "call_path", "dataflow", "evidence"))) {
            "Missing primitive labels for $name"
        }
        tasks.forEach { task ->
            validateAnchor(sourceRoot, task.source)
            task.target?.let { validateAnchor(sourceRoot, it) }
        }
        val labelReviewSha256 = if (name == "fullstack") {
            val reviewFile = File(javaClass.classLoader.getResource("benchmark/fullstack-label-review.json")!!.toURI())
            val review = json.parseToJsonElement(reviewFile.readText()).jsonObject
            assertEquals(revision, review.getValue("revision").jsonPrimitive.content)
            assertEquals(json.decodeFromJsonElement<List<RealAppTaskLabel>>(review.getValue("tasks")), tasks,
                "The source-reviewed labels were locked before analysis; keep all positive/negative labels")
            val hashes = review.getValue("sourceHashes").jsonObject
            assertEquals(hashes.keys, files.map { it.relativeTo(sourceRoot).invariantSeparatorsPath }.toSet(),
                "The independent review must cover the entire selected source tree")
            files.forEach { source -> assertEquals(hashes.getValue(source.relativeTo(sourceRoot).invariantSeparatorsPath)
                .jsonPrimitive.content, sha256(source), "Reviewed source changed: $source") }
            sha256(reviewFile)
        } else null
        val started = System.nanoTime()
        val dependencyOptions = when (name) {
            "petclinic" -> System.getProperty("realAppBenchmark.javaClasspathFile")?.let {
                DependencyContextOptions(projectRoot = repo.path, javaClasspathFile = it)
            }
            "flask" -> System.getProperty("realAppBenchmark.pythonEnvironment")?.let {
                DependencyContextOptions(projectRoot = File(repo, "examples/tutorial").path, pythonEnvironment = it)
            }
            else -> null
        }
        val analysisRoot = if (name == "fullstack") File(repo, "backend") else repo
        val analysis = analyzeProjectSources(files, analysisRoot, dependencyOptions)
        val analysisMs = elapsedMs(started)
        try {
            val result = analysis.result
            if (name == "fullstack") {
                val represented = result.components.flatMap { it.translationUnits }
                    .mapNotNull { it.location?.artifactLocation?.sourcePath }.toSet()
                val missing = files.filter { it.path !in represented }
                require(missing.isEmpty()) { "Reviewed third-app files without translation units: ${missing.map { it.relativeTo(sourceRoot) }}; represented=${represented.sorted()}" }
            }
            val heap = ManagementFactory.getMemoryMXBean().heapMemoryUsage.used
            val entries = EntryPointFinder(result).findEntryPoints("http")
            val navigator = CallGraphNavigator(result)
            val scanStarted = System.nanoTime()
            val sqliAnalyzer = if (name == "flask") TaintAnalyzer(result) else null
            val sqliCoverage = sqliAnalyzer?.coverage(PythonSqliCatalog)
            val sqliFindings = sqliAnalyzer?.analyzeCatalog(PythonSqliCatalog).orEmpty()
            val scanMs = if (name == "flask") elapsedMs(scanStarted) else null
            val taskResults = tasks.map { task ->
                evaluate(task.copy(
                    source = task.source.copy(file = File(sourceRoot, task.source.file).absoluteFile.normalize().path),
                    target = task.target?.let { it.copy(file = File(sourceRoot, it.file).absoluteFile.normalize().path) }),
                    result, entries, navigator, sqliFindings, sqliCoverage)
            }
            if (name == "flask" && System.getProperty("realAppBenchmark.requireModels") == "true") {
                val positive = taskResults.single { it.id == "flask-password-to-bound-hash" }
                require(positive.verdict == "tp" && positive.assessment?.modelsUsed?.any {
                    it.id == "werkzeug-password-hash-content" && it.version == "1" && it.libraryVersion == "3.1.9"
                } == true) { "Expected the version-checked password-hash model witness: $positive" }
                require(taskResults.single { it.id == "flask-password-not-sql-text" }.verdict == "tn")
            }
            if (name in setOf("petclinic", "flask", "fullstack")) {
                require(taskResults.filter { it.expected }.all { it.verdict == "tp" }) { "Previously covered application positive regressed: $taskResults" }
                require(taskResults.none { it.verdict == "fp" || it.verdict == "fn" }) { "Application label mismatch: $taskResults" }
                if (dependencyOptions == null) require(taskResults.all { it.verdict in setOf("tp", "tn") }) {
                    "Source-only application baseline lost coverage: $taskResults"
                }
            }
            val sourcePaths = files.map { it.absoluteFile.normalize().path }.toSet()
            val calls = result.calls.filter { call ->
                call.location?.artifactLocation?.sourcePath in sourcePaths
            }
            return RealAppRepositoryResult(
                name, revision, files.size, result.nodes.size, calls.size,
                calls.count { call -> call.invokes.any { !it.isInferred } },
                calls.count { call -> call.invokes.isNotEmpty() && call.invokes.all { it.isInferred } },
                calls.count { it.invokes.isEmpty() },
                entries.size, analysisMs, scanMs, sqliCoverage?.sourceCandidates,
                sqliCoverage?.sinkCandidates, heap, taskResults,
                calls.count { it.type !is UnknownType && it.type !is AutoType && it.type !is DynamicType },
                calls.groupingBy { it.type::class.simpleName.orEmpty() }.eachCount(),
                result.components.sumOf { it.translationUnits.size }, analysis.dependencyContext, analysis.libraryModels,
                labelReviewSha256,
            )
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    private fun evaluate(
        task: RealAppTaskLabel,
        result: TranslationResult,
        entries: List<io.github.blindhacker99.codereason.analysis.EntryPoint>,
        navigator: CallGraphNavigator,
        sqliFindings: List<RawFinding>,
        sqliCoverage: CatalogCoverage?,
    ): PrimitiveTaskResult {
        val started = System.nanoTime()
        fun score(observed: Boolean?, detail: String, incomplete: Boolean = false, assessment: QueryAssessment? = null): PrimitiveTaskResult {
            val verdict = when {
                observed == null || (incomplete && !observed) -> "unresolved"
                task.expected && observed -> "tp"
                task.expected -> "fn"
                observed -> "fp"
                else -> "tn"
            }
            return PrimitiveTaskResult(task.id, task.primitive, task.expected, observed, verdict,
                detail, elapsedMs(started), assessment,
                assessment?.let { json.encodeToString(it).toByteArray(Charsets.UTF_8).size })
        }
        when (task.primitive) {
            "entrypoint" -> {
                val function = findFunction(result, task.source) ?: return score(null, "function not uniquely resolved")
                val entry = entries.firstOrNull { it.functionId == function.id.toString() }
                return score(if (task.expected) entry != null && (task.route == null || entry.route == task.route) &&
                    (task.httpMethod == null || entry.httpMethod == task.httpMethod) else entry != null,
                    "route=${entry?.route}; method=${entry?.httpMethod}")
            }
            "direct_call", "call_slice", "call_path" -> {
                val source = findFunction(result, task.source)
                val target = task.target?.let { findFunction(result, it) }
                if (source == null || target == null) return score(null, "function not uniquely resolved")
                return when (task.primitive) {
                    "direct_call" -> score(target in source.invokedFunctions, "owned CPG call edge")
                    "call_slice" -> {
                        val slice = navigator.slice(source, "forward", 3, 500, target)
                        score(slice.nodes.any { it.function.nodeId == target.id.toString() },
                            "nodes=${slice.nodes.size}; gaps=${slice.unresolvedCalls.size}; truncated=${slice.truncated}",
                            slice.assessment?.outcome == "unknown", slice.assessment)
                    }
                    else -> {
                        val paths = navigator.paths(listOf(source), target, 3, 10, 1000)
                        score(paths.paths.isNotEmpty(),
                            "paths=${paths.paths.size}; status=${paths.status}; gaps=${paths.unresolvedCalls.size}",
                            paths.assessment.outcome == "unknown", paths.assessment)
                    }
                }
            }
            "dataflow", "evidence" -> {
                val source = findSourceNode(result, task.source)
                val target = task.target?.let { findArgument(result, it) }
                if (source == null || target == null) return score(null, "value endpoint not uniquely resolved")
                if (task.primitive == "dataflow") {
                    val walk = traverseDataflow(source, "forward", 10_000, result, target)
                    return score(target in walk.reachable,
                        "nodes=${walk.reachable.size}; gaps=${walk.stoppedAt.size}; truncated=${walk.truncated}",
                        walk.assessment?.outcome == "unknown", walk.assessment)
                }
                val chain = traceAndBuildChain(source, target, "custom", EvidenceChainBuilder(), result)
                val faithful = chain.reachable && chain.steps.size >= 2 &&
                    chain.steps.first().nodeId == source.id.toString() &&
                    chain.steps.last().nodeId == target.id.toString() &&
                    chain.steps.dropLast(1).all { it.edgeToNext?.observed == true }
                return score(faithful, "status=${chain.status}; steps=${chain.steps.size}",
                    !faithful && chain.status == "incomplete", chain.assessment)
            }
            "catalog_sqli" -> {
                if (sqliCoverage == null || sqliCoverage.sourceCandidates == 0 ||
                    sqliCoverage.sinkCandidates == 0) {
                    return score(null, "SQL catalog has no source or sink coverage in this application")
                }
                val call = result.calls.singleOrNull { candidate ->
                    matches(candidate.location?.artifactLocation?.sourcePath,
                        candidate.location?.region?.startLine, task.source) &&
                        candidate.name.localName == task.source.call
                }
                val sink = call?.arguments?.firstOrNull()
                val sourceCovered = task.target?.let { location ->
                    sqliCoverage.sourceExamples.any { example ->
                        matches(example.file, example.line, location)
                    }
                } == true
                val sinkCovered = sink != null && sqliCoverage.sinkExamples.any { it.nodeId == sink.id.toString() }
                if (!sourceCovered || !sinkCovered) {
                    return score(null, "labeled form source or SQL query-text sink not covered by catalog")
                }
                val hits = sqliFindings.filter { finding ->
                    !finding.sanitized && matches(finding.sink.node.location?.artifactLocation?.sourcePath,
                        finding.sink.node.location?.region?.startLine, task.source)
                }
                return score(hits.isNotEmpty(), "source and query-text sink covered; unsanitized findings=${hits.size}")
            }
            else -> error("Unknown real-app task primitive: ${task.primitive}")
        }
    }

    private fun validateAnchor(sourceRoot: File, location: RealAppLocation) {
        val file = File(sourceRoot, location.file)
        require(file.isFile) { "Missing label source: $file" }
        val lines = file.readLines()
        require(location.line in 1..lines.size && location.anchor in lines[location.line - 1]) {
            "Stale real-app label at $file:${location.line}: ${location.anchor}"
        }
    }

    private fun findFunction(result: TranslationResult, location: RealAppLocation): Function? =
        result.functions.filter { function ->
            function.location?.artifactLocation?.sourcePath == location.file &&
                function.name.localName == location.function
        }.singleOrNull()

    private fun findSourceNode(result: TranslationResult, location: RealAppLocation): Node? {
        if (location.parameter != null) return findFunction(result, location)?.parameters
            ?.singleOrNull { it.name.localName == location.parameter }
        return result.nodes.filter { node ->
            matches(node.location?.artifactLocation?.sourcePath, node.location?.region?.startLine, location) &&
                node::class.simpleName == location.nodeType && node.code == location.code
        }.singleOrNull()
    }

    private fun findArgument(result: TranslationResult, location: RealAppLocation): Node? =
        result.calls.filter { call ->
            matches(call.location?.artifactLocation?.sourcePath, call.location?.region?.startLine, location) &&
                call.name.localName == location.call
        }.singleOrNull()?.arguments?.getOrNull(requireNotNull(location.argumentIndex))

    private fun matches(file: String?, line: Int?, location: RealAppLocation) =
        file == location.file && line == location.line

    private fun elapsedMs(started: Long) = (System.nanoTime() - started) / 1_000_000.0

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun markdown(report: RealAppReport): String = buildString {
        appendLine("# Pinned real application benchmark")
        appendLine()
        appendLine("Spring PetClinic, Flaskr and FastAPI full-stack application source at exact revisions. CPG SHA-256: `${report.cpgCoreSha256}`. Source-reviewed anchors and expected tasks are in `real-app-tasks.json`; the third app's frozen review also records all source hashes.")
        appendLine()
        appendLine("| Repository | Revision | Source files | Nodes | App calls concrete / inferred / unresolved | Known return types | Units | Context | HTTP entries | SQL sources / sinks | Analysis ms | SQL scan ms | Heap after analysis MiB |")
        appendLine("| --- | --- | ---: | ---: | --- | ---: | ---: | --- | ---: | --- | ---: | ---: | ---: |")
        report.repositories.forEach { repo ->
            appendLine("| ${repo.name} | `${repo.revision.take(12)}` | ${repo.sourceFiles} | ${repo.nodes} | ${repo.callsWithConcreteTarget}/${repo.callsWithInferredTargetOnly}/${repo.callsWithNoTarget} | ${repo.callsWithKnownReturnType} | ${repo.translationUnits} | ${repo.dependencyContext.mode} | ${repo.httpEntrypoints} | ${repo.sqliSourceCandidates ?: "n/a"}/${repo.sqliSinkCandidates ?: "n/a"} | ${"%.1f".format(repo.analysisMs)} | ${repo.sqliScanMs?.let { "%.1f".format(it) } ?: "n/a"} | ${"%.1f".format(repo.heapAfterAnalysisBytes / 1048576.0)} |")
        }
        appendLine()
        appendLine("| Repository | Primitive | TP | FN | FP | TN | Unresolved | Median task ms |")
        appendLine("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        report.repositories.forEach { repo ->
            repo.tasks.groupBy { it.primitive }.toSortedMap().forEach { (primitive, tasks) ->
                val counts = tasks.groupingBy { it.verdict }.eachCount()
                val sorted = tasks.map { it.durationMs }.sorted()
                appendLine("| ${repo.name} | $primitive | ${counts["tp"] ?: 0} | ${counts["fn"] ?: 0} | ${counts["fp"] ?: 0} | ${counts["tn"] ?: 0} | ${counts["unresolved"] ?: 0} | ${"%.2f".format(sorted[sorted.size / 2])} |")
            }
        }
        appendLine()
        appendLine("The source anchors are checked against pinned checkouts before analysis. A missing or ambiguous CPG endpoint and a negative graph query with target-relevant gaps or an exhausted answer-affecting budget are unresolved. Scoped graph negatives are counted under their explicit assumptions and do not prove runtime impossibility. Times are single in-process observations, not MCP transport latency or steady-state throughput. The Python SQL labels verify specific parameterized call sites, not whole-application safety. FastAPI labels assert handler/method classification, not the settings-dependent global API mount prefix. These three examples and the OWASP samples do not establish arbitrary-project accuracy.")
    }
}
