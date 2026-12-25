package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.*
import io.github.blindhacker99.codereason.analysis.*
import java.io.File
import kotlin.test.*

class JavaUncertaintyNavigationIntegrationTest {
    companion object {
        private val result by lazy {
            val root = File(JavaUncertaintyNavigationIntegrationTest::class.java.classLoader
                .getResource("fixtures/java/uncertainty-navigation")!!.toURI())
            analyzeProjectSources(root.walkTopDown().filter { it.extension == "java" && it.name != "Witness.java" }.toList(), root).result
        }
        private fun fn(name: String) = result.functions.single { !it.isInferred && it.name.toString() == "navigation.$name" }
    }

    @Test
    fun `two missing local boundaries retain dispatch alternatives as uncertainty only`() {
        val nav = CallGraphNavigator(result)
        for (target in listOf(fn("Sink.alpha"), fn("Sink.beta"))) {
            val paths = nav.paths(listOf(fn("Entry.route")), target, 12, 2, 5000)
            assertEquals("unknown", paths.assessment.outcome)
            assertTrue(paths.paths.isEmpty(), "Candidate declarations must never become accepted edges")
            assertTrue(paths.assessment.relevantGaps.any { it.code?.startsWith("Relay.forward") == true })
            assertFalse(paths.assessment.budgets.any { it.exhausted })
            assertEquals("cpg_call_graph", paths.assessment.graph)
        }
    }

    @Test
    fun `candidate relevance respects receiver and incompatible overloads`() {
        val nav = CallGraphNavigator(result)
        for (name in listOf("Sink.wrongOverload", "Sink.wrongType", "Sink.unrelatedOwner")) {
            val paths = nav.paths(listOf(fn("Entry.route")), fn(name), 12, 2, 5000)
            assertEquals("no_path_in_analyzed_graph", paths.assessment.outcome, "$name: ${paths.assessment}")
        }
        assertEquals("no_path_in_analyzed_graph", nav.paths(listOf(fn("Entry.unrelated")), fn("Sink.alpha"), 12, 2, 5000).assessment.outcome)
    }

    @Test
    fun `function valued field behind a missing local call is an uncertainty frontier`() {
        val nav = CallGraphNavigator(result)
        for (target in listOf(fn("Sink.left"), fn("Sink.right"))) {
            val paths = nav.paths(listOf(fn("Formatter.entry")), target, 12, 2, 5000)
            assertEquals("unknown", paths.assessment.outcome)
            assertTrue(paths.paths.isEmpty())
            assertTrue(paths.assessment.relevantGaps.isNotEmpty())
        }
        val direct = nav.paths(listOf(fn("Formatter.format")), fn("Sink.left"), 12, 2, 5000)
        assertEquals("unknown", direct.assessment.outcome)
        assertTrue(direct.assessment.relevantGaps.any { it.relevance == "JAVA_FUNCTION_VALUE_TARGET_NOT_BOUNDED" })
    }

    @Test
    fun `unbound generic argument leaves overload alternatives uncertain`() {
        val nav = CallGraphNavigator(result)
        for (name in listOf("Sink.left", "Sink.right")) {
            val paths = nav.paths(listOf(fn("Formatter.fromList")), fn(name), 12, 2, 5000)
            assertEquals("unknown", paths.assessment.outcome)
            assertTrue(paths.paths.isEmpty(), "An unbound generic result cannot select an overload")
        }
    }

    @Test
    fun `candidate work exhaustion cannot produce a negative answer`() {
        val paths = CallGraphNavigator(result).paths(listOf(fn("Entry.route")), fn("Sink.wrongOverload"), 12, 2, 3)
        assertEquals("unknown", paths.assessment.outcome)
        assertTrue(paths.paths.isEmpty())
        assertTrue(paths.assessment.budgets.single { it.name == "java_uncertainty_work" }.exhausted)
    }

    @Test
    fun `uncertainty analysis leaves raw invokes DFG and accepted witnesses unchanged`() {
        val raw = result.calls.associateWith { it.invokes.toList() }
        val dfg = result.nodes.associateWith { it.nextDFG.toSet() }
        val nav = CallGraphNavigator(result)
        nav.paths(listOf(fn("Entry.route")), fn("Sink.alpha"), 12, 2, 5000)
        nav.paths(listOf(fn("Formatter.entry")), fn("Sink.left"), 12, 2, 5000)
        val direct = nav.paths(listOf(fn("Entry.direct")), fn("Sink.alpha"), 12, 2, 5000)
        assertEquals("witnessed_path", direct.assessment.outcome)
        assertTrue(direct.paths.single().edges.all { it.resolution == null })
        assertEquals(raw, result.calls.associateWith { it.invokes.toList() })
        assertEquals(dfg, result.nodes.associateWith { it.nextDFG.toSet() })
    }
}
