package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import io.github.blindhacker99.codereason.analysis.*
import io.github.blindhacker99.codereason.tools.traceAndBuildChain
import java.io.File
import kotlin.test.*

class HardSemanticsIntegrationTest {
    private fun fixture(path: String) = File(javaClass.classLoader.getResource("fixtures/hard-semantics/$path")!!.toURI())
    private fun withAnalysis(path: String, body: (ProjectAnalysis) -> Unit) {
        val file = fixture(path)
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try { body(analysis) } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `deferred bodies are not direct invocations and callback unknowns stay target relevant`() {
        withAnalysis("java/DeferredCallbacks.java") { analysis ->
            val result = analysis.result
            val target = result.functions.single { it.name.localName == "sink" && !it.isInferred }
            val saved = result.functions.single { it.name.localName == "saveOnly" }
            // The upstream AST shortcut includes the nested call; invocation ownership does not.
            assertTrue(target in saved.callees)
            assertTrue(target !in saved.invokedFunctions)
            assertTrue(saved !in result.invocationCallersOf(target))
            val navigator = CallGraphNavigator(result)
            assertEquals("no_path_in_analyzed_graph", navigator.paths(listOf(saved), target, 12, 3, 5000).assessment.outcome)
            for (name in listOf("deferred", "methodReference", "invokeNow")) {
                val answer = navigator.paths(listOf(result.functions.single { it.name.localName == name }), target, 12, 3, 5000)
                assertEquals("unknown", answer.assessment.outcome, name)
                assertTrue(answer.paths.isEmpty())
                assertTrue(answer.assessment.relevantGaps.any { it.file?.endsWith("DeferredCallbacks.java") == true && it.line != null })
            }
        }
        withAnalysis("python/deferred_tasks.py") { analysis ->
            val result = analysis.result
            val target = result.functions.single { it.name.localName == "sink" && !it.isInferred }
            val navigator = CallGraphNavigator(result)
            for (name in listOf("save_only", "deferred")) {
                val source = result.functions.single { it.name.localName == name }
                assertTrue(target !in source.invokedFunctions)
                assertEquals("unknown", navigator.paths(listOf(source), target, 12, 3, 5000).assessment.outcome)
            }
            val source = result.functions.single { it.name.localName == "invoke_now" }
            assertEquals("witnessed_path", navigator.paths(listOf(source), target, 12, 3, 5000).assessment.outcome)
            val unrelated = result.functions.single { it.name.localName == "invoke_now" }
            val registration = result.functions.single { it.name.localName == "deferred" }
            assertEquals("no_path_in_analyzed_graph", navigator.paths(listOf(registration), unrelated, 12, 3, 5000).assessment.outcome)
        }
    }

    @Test
    fun `concrete override bodies replace abstract shortcuts and injected dispatch remains unknown`() {
        withAnalysis("java/DispatchHandlers.java") { analysis ->
            val result = analysis.result
            assertEquals(4, analysis.javaDispatchRefinement.edgesRemoved)
            for ((name, expected) in listOf("process" to "witnessed_path", "fixed" to "no_path_in_analyzed_graph")) {
                val function = result.functions.single { it.name.localName == name }
                val source = function.parameters.first()
                val target = function.ownedCalls.single { it.name.localName == "execute" }.arguments.single()
                val walk = traverseDataflow(source, "forward", 2000, result, target)
                assertEquals(expected, walk.assessment?.outcome, name)
                assertEquals(expected, traverseDataflow(target, "backward", 2000, result, source).assessment?.outcome, "$name backward")
                assertEquals(expected, traceAndBuildChain(source, target, "custom", EvidenceChainBuilder(), result).assessment?.outcome, name)
                assertTrue(walk.assessment!!.modelsConsidered.any { it.id == "java-concrete-dispatch-refinement" })
                assertTrue(walk.witnessEdges.none { it.functionSummary && it.end === target })
                if (name == "process") {
                    assertTrue(walk.witness.filterIsInstance<Function>().any { it.name.toString() == "PassThrough.encode" })
                    assertTrue(walk.assessment.modelsUsed.none { it.id == "cpg-declared-bodyless-propagation" })
                }
            }
            val injected = result.functions.single { it.name.localName == "injected" }
            val implementation = result.functions.single { it.name.toString() == "PassThrough.encode" }
            val answer = CallGraphNavigator(result).paths(listOf(injected), implementation, 12, 3, 5000).assessment
            assertEquals("unknown", answer.outcome)
            assertTrue(answer.relevantGaps.any { it.reason == "DECLARED_DISPATCH_WITHOUT_BODY" && it.line == 19 })
            val unrelated = result.functions.single { it.name.toString() == "UnrelatedLogger.encode" }
            assertEquals("no_path_in_analyzed_graph", CallGraphNavigator(result)
                .paths(listOf(injected), unrelated, 12, 3, 5000).assessment.outcome)
        }
        withAnalysis("python/plugin_pipeline.py") { analysis ->
            for ((name, expected) in listOf("process" to "witnessed_path", "fixed" to "no_path_in_analyzed_graph")) {
                val function = analysis.result.functions.single { it.name.localName == name }
                val source = function.parameters.first()
                val target = function.ownedCalls.single { it.name.localName == "execute" }.arguments.single()
                assertEquals(expected, traverseDataflow(source, "forward", 2000, analysis.result, target).assessment?.outcome)
            }
        }
    }

    @Test
    fun `reflection and dynamic imports are source located unknowns including literal names`() {
        for ((path, targetName) in listOf("java/ReflectivePlugins.java" to "ReflectivePlugins.plugin",
            "python/plugin_pipeline.py" to "plugin_pipeline.PassThrough.encode")) {
            withAnalysis(path) { analysis ->
                val result = analysis.result
                val target = result.functions.single { it.name.toString() == targetName }
                val navigator = CallGraphNavigator(result)
                for (name in listOf("configured", "literal")) {
                    val source = result.functions.single { it.name.localName == name }
                    val answer = navigator.paths(listOf(source), target, 12, 3, 5000).assessment
                    assertEquals("unknown", answer.outcome)
                    assertTrue(answer.relevantGaps.any { it.file?.endsWith(File(path).name) == true && it.line != null && it.relevance == "DYNAMIC_TARGET_NOT_BOUNDED" })
                }
                if (path.endsWith(".java")) {
                    val source = result.functions.single { it.name.localName == "unrelated" }
                    assertEquals("no_path_in_analyzed_graph", navigator.paths(listOf(source), target, 12, 3, 5000).assessment.outcome)
                }
            }
        }
    }

    @Test
    fun `SQL session exec is an ordinary method while builtin exec remains dynamic`() {
        withAnalysis("python/ordinary_exec.py") { analysis ->
            val result = analysis.result
            val target = result.functions.single { it.name.localName == "target" }
            val navigator = CallGraphNavigator(result)
            for (name in listOf("query", "local", "evaluate", "module_evaluate")) {
                val source = result.functions.single { it.name.localName == name }
                val expected = if (name in setOf("query", "local")) "no_path_in_analyzed_graph" else "unknown"
                val answer = navigator.paths(listOf(source), target, 12, 3, 5000).assessment
                assertEquals(expected, answer.outcome, name)
                if (expected == "unknown") assertTrue(answer.relevantGaps.any { it.relevance == "DYNAMIC_TARGET_NOT_BOUNDED" && it.line != null })
            }
        }
    }

    @Test
    fun `local heap and collection aliases expose missing effects and suppress overwrite false paths`() {
        for ((path, names) in listOf("java/SharedCommand.java" to listOf("alias", "separate", "listAlias", "listOverwrite"),
            "python/shared_state.py" to listOf("alias", "separate", "list_alias", "list_overwrite"))) {
            withAnalysis(path) { analysis ->
                val result = analysis.result
                for (name in names) {
                    val function = result.functions.single { it.name.localName == name }
                    val source = function.parameters.first()
                    val target = function.ownedCalls.single { it.name.localName == "sink" }.arguments.single()
                    val expected = if (name == "separate") "no_path_in_analyzed_graph" else "unknown"
                    val forward = traverseDataflow(source, "forward", 2000, result, target)
                    val backward = traverseDataflow(target, "backward", 2000, result, source)
                    val trace = traceAndBuildChain(source, target, "custom", EvidenceChainBuilder(), result)
                    assertEquals(expected, forward.assessment?.outcome, "$path $name forward")
                    assertEquals(expected, backward.assessment?.outcome, "$path $name backward")
                    assertEquals(expected, trace.assessment?.outcome, "$path $name trace")
                    assertTrue(forward.witness.isEmpty())
                    assertTrue(trace.steps.isEmpty())
                    if (expected == "unknown") assertTrue(forward.assessment!!.relevantGaps.any {
                        it.reason in setOf("LOCAL_HEAP_ALIAS_EFFECT_NOT_MODELED", "LOCAL_COLLECTION_ALIAS_EFFECT_NOT_MODELED") && it.file != null && it.line != null
                    })
                    assertTrue(forward.assessment!!.relevantGaps.none { gap -> forward.assessment.incidentalGaps.any { it.nodeId == gap.nodeId } })
                }
            }
        }
    }
}
