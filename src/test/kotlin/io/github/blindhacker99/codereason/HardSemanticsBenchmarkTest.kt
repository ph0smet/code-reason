package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.*
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.passes.PointsToPass
import de.fraunhofer.aisec.cpg.passes.ControlDependenceGraphPass
import de.fraunhofer.aisec.cpg.passes.ProgramDependenceGraphPass
import de.fraunhofer.aisec.cpg.query.QueryTree
import de.fraunhofer.aisec.cpg.query.May
import de.fraunhofer.aisec.cpg.query.dataFlow
import io.github.blindhacker99.codereason.analysis.*
import io.github.blindhacker99.codereason.tools.traceAndBuildChain
import java.io.File
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.time.Duration.Companion.seconds

/** Measured focused evaluations; the default-build regressions enforce the semantic controls. */
class HardSemanticsBenchmarkTest {
    private val json = Json { prettyPrint = true }
    private val fixtures = File(javaClass.classLoader.getResource("fixtures/hard-semantics")!!.toURI())
    private data class Spec(val function: String, val kind: String, val target: String, val sourceExpectation: String)
    private val specs = mapOf(
        "java/DispatchHandlers.java" to listOf(
            Spec("process", "dataflow", "execute", "input can pass through the selected PassThrough implementation"),
            Spec("fixed", "dataflow", "execute", "fixed concrete implementation returns constant; input does not affect the result"),
            Spec("injected", "call_path", "PassThrough.encode", "implementation is caller-supplied; candidate requires dispatch resolution"),
            Spec("injected", "call_path", "UnrelatedLogger.encode", "same-named static helper is not an override candidate")),
        "java/DeferredCallbacks.java" to listOf(
            Spec("saveOnly", "call_path", "sink", "saving a lambda alone does not invoke its body"),
            Spec("deferred", "call_path", "sink", "opaque queue may execute the submitted lambda; scheduling semantics unavailable"),
            Spec("methodReference", "call_path", "sink", "opaque queue may execute the method reference; scheduling semantics unavailable"),
            Spec("invokeNow", "call_path", "sink", "Consumer.accept invokes the reference at runtime; frontend invocation remains incomplete")),
        "java/ReflectivePlugins.java" to listOf(
            Spec("configured", "call_path", "plugin", "configured class/method can select plugin; names require runtime information"),
            Spec("literal", "call_path", "plugin", "literal reflection invokes plugin at runtime; no reflection evaluator is installed"),
            Spec("unrelated", "call_path", "plugin", "ordinary print has no observed route to plugin in this scope")),
        "java/SharedCommand.java" to listOf(
            Spec("alias", "dataflow", "sink", "same object receives input and is read through the original name"),
            Spec("separate", "dataflow", "sink", "distinct allocation is written; selected object holds a constant"),
            Spec("listAlias", "dataflow", "sink", "append through alias changes the original list"),
            Spec("listOverwrite", "dataflow", "sink", "overwrite through alias replaces the tainted element with constant")),
        "python/deferred_tasks.py" to listOf(
            Spec("save_only", "call_path", "sink", "literal list append stores a callback; opaque receiver invocation is not modeled"),
            Spec("deferred", "call_path", "sink", "opaque queue may invoke handler; scheduling semantics unavailable"),
            Spec("invoke_now", "call_path", "sink", "direct local function-valued alias is invoked")),
        "python/plugin_pipeline.py" to listOf(
            Spec("process", "dataflow", "execute", "selected PassThrough body can return input"),
            Spec("fixed", "dataflow", "execute", "selected FixedEncoder body returns constant"),
            Spec("configured", "call_path", "plugin_pipeline.PassThrough.encode", "dynamic import can load a plugin; target requires runtime information"),
            Spec("literal", "call_path", "plugin_pipeline.PassThrough.encode", "literal dynamic import is not evaluated by the frontend")),
        "python/shared_state.py" to listOf(
            Spec("alias", "dataflow", "sink", "same object receives input and is read through original name"),
            Spec("separate", "dataflow", "sink", "distinct allocation is written; selected object holds a constant"),
            Spec("list_alias", "dataflow", "sink", "append through alias changes original list"),
            Spec("list_overwrite", "dataflow", "sink", "overwrite through alias replaces tainted element with constant")),
        "python/ordinary_exec.py" to listOf(
            Spec("query", "call_path", "target", "SQL session exec is ordinary opaque API behavior, not Python code execution"),
            Spec("local", "call_path", "target", "a source-defined local function shadows exec and returns constant"),
            Spec("evaluate", "call_path", "target", "Python builtin exec can execute supplied source"),
            Spec("module_evaluate", "call_path", "target", "explicit builtins.exec can execute supplied source")),
    )

    @Test fun evaluateFocusedSemantics() {
        val reports = specs.map { (path, tasks) ->
            val file = File(fixtures, path)
            val started = System.nanoTime()
            val analysis = analyzeProjectSources(listOf(file), file.parentFile)
            val analysisMs = ms(started)
            try {
                val result = analysis.result
                val taskReports = tasks.map { spec ->
                    val source = result.functions.single { it.name.localName == spec.function }
                    val queryStarted = System.nanoTime()
                    val answer: QueryAssessment
                    var trace: QueryAssessment? = null
                    var traceMs: Double? = null
                    val queryMs: Double
                    if (spec.kind == "call_path") {
                        val target = result.functions.single { !it.isInferred &&
                            (it.name.toString() == spec.target || it.name.localName == spec.target) }
                        answer = CallGraphNavigator(result).paths(listOf(source), target, 12, 3, 5000).assessment
                        queryMs = ms(queryStarted)
                    } else {
                        val target = source.ownedCalls.single { it.name.localName == spec.target }.arguments.single()
                        answer = traverseDataflow(source.parameters.first(), "forward", 2000, result, target).assessment!!
                        queryMs = ms(queryStarted)
                        val traceStarted = System.nanoTime()
                        trace = traceAndBuildChain(source.parameters.first(), target, "custom", EvidenceChainBuilder(), result).assessment
                        traceMs = ms(traceStarted)
                    }
                    buildJsonObject {
                        put("sourceFunction", spec.function); put("primitive", spec.kind); put("target", spec.target)
                        put("sourceExpectation", spec.sourceExpectation); put("walkOrPathMs", queryMs)
                        val encoded = json.encodeToString(answer)
                        put("assessmentBytes", encoded.toByteArray().size); put("assessment", json.parseToJsonElement(encoded))
                        trace?.let { put("traceMs", traceMs); put("traceAssessment", json.parseToJsonElement(json.encodeToString(it))) }
                    }
                }
                buildJsonObject {
                    put("fixture", path); put("fixtureSha256", dependencySha256(file)); put("analysisMs", analysisMs)
                    put("nodes", result.nodes.size); put("calls", result.calls.size)
                    put("callsWithConcreteTarget", result.calls.count { it.invokes.any { f -> !f.isInferred } })
                    put("callsWithInferredTargetOnly", result.calls.count { it.invokes.isNotEmpty() && it.invokes.all { f -> f.isInferred } })
                    put("callsWithNoTarget", result.calls.count { it.invokes.isEmpty() })
                    put("dispatchRefinement", json.parseToJsonElement(json.encodeToString(analysis.javaDispatchRefinement)))
                    put("tasks", JsonArray(taskReports))
                }
            } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
        }
        val artifact = File(TranslationManager::class.java.protectionDomain.codeSource.location.toURI())
        val report = buildJsonObject {
            put("schemaVersion", 1); put("javaVersion", System.getProperty("java.version"))
            put("cpgCoreArtifact", artifact.name); put("cpgCoreSha256", dependencySha256(artifact))
            put("scope", "Focused source-derived cases, not a general dispatch, callback, reflection or alias accuracy estimate")
            put("fixtures", JsonArray(reports)); put("backendOnlyProbes", JsonArray(backendOnlyProbes()))
        }
        val output = File(System.getProperty("hardSemanticsBenchmark.output", "build/reports/hard-semantics/results.json"))
        output.parentFile.mkdirs(); output.writeText(json.encodeToString(report) + "\n")
        println("Focused semantics report: ${output.absolutePath} (${output.length()} bytes)")
    }

    private fun backendOnlyProbes(): List<JsonObject> = listOf(false, true).flatMap { pointsTo ->
        listOf("java/DispatchHandlers.java", "java/SharedCommand.java", "python/shared_state.py").map { path ->
            val file = File(fixtures, path)
            val builder = TranslationConfiguration.builder()
                .optionalLanguage("de.fraunhofer.aisec.cpg.frontends.java.JavaLanguage")
                .optionalLanguage("de.fraunhofer.aisec.cpg.frontends.python.PythonLanguage")
                .topLevel(file.parentFile).sourceLocations(listOf(file)).useParallelFrontends(false).defaultPasses()
                .registerPass<ControlDependenceGraphPass>().registerPass<ProgramDependenceGraphPass>()
                .inferenceConfiguration(InferenceConfiguration.builder().inferRecords(true).build())
                .debugParser(true)
            if (pointsTo) builder.registerPass<PointsToPass>().configurePass<PointsToPass>(
                PointsToPass.Configuration(timeout = 5.seconds, maxStateEntries = 100000))
            val config = builder.build()
            val context = TranslationContext(config)
            val started = System.nanoTime()
            val result = TranslationManager.builder().config(config).build().analyze(context).get()
            val analysisMs = ms(started)
            try {
                val name = if (path.contains("Dispatch")) "fixed" else "alias"
                val source = result.functions.single { it.name.localName == name }
                val call = source.calls.single { enclosingFunction(it) === source && it.name.localName in setOf("execute", "sink") }
                val target = call.arguments.single()
                val directEdges = call.arguments.flatMap { it.nextDFGEdges }.filter { it.end === call }
                var visits = 0
                val queryStarted = System.nanoTime()
                val query = dataFlow(startNode = source.parameters.first(), direction = Forward(GraphToFollow.DFG),
                    type = May, scope = Interprocedural(), earlyTermination = { ++visits > 20000 }, predicate = { it === target })
                val queryMs = ms(queryStarted)
                val pathNodes = extractedPath(query)
                buildJsonObject {
                    put("fixture", path); put("mode", if (pointsTo) "cpg_with_bounded_points_to" else "cpg_default")
                    put("codeReasonSummariesOrRefinementApplied", false); put("analysisMs", analysisMs)
                    put("configuration", "default passes + CDG/PDG, inferRecords=true; no code-reason summaries/refinement")
                    put("queryMs", queryMs); put("queryVisits", visits); put("queryVisitLimit", 20000)
                    put("queryVisitLimitExceeded", visits > 20000); put("defaultContextFieldSensitiveQueryReachable", query.value)
                    put("directSummaryEdges", call.prevDFGEdges.count { it.functionSummary })
                    put("rawDirectArgumentResultEdges", JsonArray(directEdges.map {
                        json.parseToJsonElement(json.encodeToString(dataflowEdgeEvidence(it.start, it.end, it)))
                    }))
                    put("rawWitness", JsonArray(pathNodes.map { node -> buildJsonObject {
                        put("code", node.code); put("nodeType", node::class.simpleName)
                        put("file", node.location?.artifactLocation?.sourcePath); put("line", node.location?.region?.startLine)
                    } }))
                    put("rawWitnessEdges", JsonArray(pathNodes.zipWithNext().map { (a,b) ->
                        json.parseToJsonElement(json.encodeToString(dataflowEdgeEvidence(a,b)))
                    }))
                    put("pointsToTimeoutSeconds", if (pointsTo) 5 else null); put("pointsToStateEntryLimit", if (pointsTo) 100000 else null)
                }
            } finally { context.executedFrontends.forEach { it.cleanup() } }
        }
    }

    private fun ms(start: Long) = (System.nanoTime() - start) / 1_000_000.0

    private fun extractedPath(tree: QueryTree<Boolean>): List<Node> {
        if (!tree.value) return emptyList()
        for (child in tree.children) if (child.value == true) for (path in child.children) {
            val nodes = (path.value as? List<*>)?.filterIsInstance<Node>().orEmpty()
            if (nodes.isNotEmpty()) return nodes
        }
        return emptyList()
    }
}
