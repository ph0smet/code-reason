package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.*
import io.github.blindhacker99.codereason.analysis.*
import io.github.blindhacker99.codereason.tools.traceAndBuildChain
import java.io.File
import kotlin.test.*

class QueryAssessmentIntegrationTest {
    private fun analyze() = File(javaClass.classLoader.getResource("fixtures/query-semantics/QuerySemantics.java")!!.toURI())
        .let { analyzeProjectSources(listOf(it), it.parentFile) }

    @Test
    fun `an incidental external call does not make a constant argument unknown`() {
        val analysis = analyze()
        val result = analysis.result
        val source = result.functions.single { it.name.localName == "ordinary" }.parameters.single()
        val target = result.calls.single { it.name.localName == "sink" && it.arguments.first().code?.contains("fixed SQL") == true }.arguments.first()
        val walk = traverseDataflow(source, "forward", 500, result, target)
        val answer = requireNotNull(walk.assessment)
        assertEquals("no_path_in_analyzed_graph", answer.outcome)
        assertTrue(answer.relevantGaps.isEmpty())
        assertTrue(answer.incidentalGaps.any { it.code?.contains("Audit.log") == true && it.line != null })
        assertFalse(answer.runtimeReachabilityProven)
        assertTrue(answer.assumptions.any { it.contains("heap effects") })
        val chain = traceAndBuildChain(source, target, "custom", EvidenceChainBuilder(), result)
        assertEquals("not_found", chain.status)
        assertEquals(answer.outcome, chain.assessment?.outcome)
        assertTrue(chain.steps.isEmpty())
    }

    @Test
    fun `positive endpoints return an observed witness despite other gaps`() {
        val analysis = analyze()
        val result = analysis.result
        val source = result.functions.single { it.name.localName == "positive" }.parameters.single()
        val target = result.calls.single { it.name.localName == "sink" && it.arguments.first().code == "input" }.arguments.first()
        val walk = traverseDataflow(source, "forward", 500, result, target)
        assertEquals("witnessed_path", walk.assessment?.outcome)
        assertEquals(source, walk.witness.first())
        assertEquals(target, walk.witness.last())
        assertTrue(walk.witness.zipWithNext().all { (a, b) -> b in a.nextDFG })
        val chain = traceAndBuildChain(source, target, "custom", EvidenceChainBuilder(), result)
        assertEquals("witnessed_path", chain.assessment?.outcome)
        assertTrue(chain.steps.dropLast(1).all { it.edgeToNext?.observed == true })
    }

    @Test
    fun `call paths distinguish ordinary external calls from reflection`() {
        val result = analyze().result
        val ordinary = result.functions.single { it.name.localName == "ordinary" }
        val reflective = result.functions.single { it.name.localName == "reflective" }
        val target = result.functions.single { it.name.localName == "target" }
        val navigator = CallGraphNavigator(result)
        val plain = navigator.paths(listOf(ordinary), target, 10, 10, 1000)
        assertEquals("no_path_in_analyzed_graph", plain.assessment.outcome)
        assertTrue(plain.assessment.incidentalGaps.any { it.code?.contains("Audit.log") == true })
        val dynamic = navigator.paths(listOf(reflective), target, 10, 10, 1000)
        assertEquals("unknown", dynamic.assessment.outcome)
        assertTrue(dynamic.assessment.relevantGaps.any { it.file != null && it.line != null && it.code?.contains("invoke") == true })
        val slice = navigator.slice(ordinary, "forward", 10, 100, target)
        assertEquals(plain.assessment.outcome, slice.assessment?.outcome)
    }

    @Test
    fun `a visible callback is relevant to its candidate target only`() {
        val file = File(javaClass.classLoader.getResource("fixtures/query-semantics/callbacks.py")!!.toURI())
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val result = analysis.result
            val source = result.functions.single { it.name.localName == "schedule" }
            val target = result.functions.single { it.name.localName == "requested" }
            val unrelated = result.functions.single { it.name.localName == "unrelated" }
            val navigator = CallGraphNavigator(result)
            val callback = navigator.paths(listOf(source), target, 10, 10, 1000)
            assertEquals("unknown", callback.assessment.outcome)
            assertTrue(callback.assessment.relevantGaps.any { it.relevance == "CALLBACK_CANDIDATE_ON_TARGET_CONE" && it.line == 10 })
            val separate = navigator.paths(listOf(source), unrelated, 10, 10, 1000)
            assertEquals("no_path_in_analyzed_graph", separate.assessment.outcome)
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `work limits keep unwitnessed results unknown and identify the budget`() {
        val result = analyze().result
        val source = result.functions.single { it.name.localName == "ordinary" }.parameters.single()
        val target = result.functions.single { it.name.localName == "target" }
        val walk = traverseDataflow(source, "forward", 1, result, target)
        assertEquals("unknown", walk.assessment?.outcome)
        assertTrue(walk.assessment!!.budgets.any { it.name == "reachable_nodes" && it.exhausted })
        val chain = traceAndBuildChain(source, target, "custom", EvidenceChainBuilder(), result, maxQueryWork = 1)
        assertEquals("unknown", chain.assessment?.outcome)
        assertTrue(chain.assessment!!.budgets.any { it.name == "cpg_query_node_visits" && it.exhausted })
        assertTrue(chain.steps.isEmpty())
        val slice = CallGraphNavigator(result).slice(result.functions.single { it.name.localName == "positive" },
            "forward", 10, 1, result.functions.single { it.name.localName == "sink" })
        assertEquals("unknown", slice.assessment?.outcome)
        assertTrue(slice.assessment!!.witnessNodeIds.isEmpty())
    }

    @Test
    fun `inferred transitions into the selected unrelated caller remain relevant`() {
        val root = File(javaClass.classLoader.getResource("fixtures/java/catalog/InferredCallContextEarlier.java")!!.toURI()).parentFile
        val analysis = analyzeProjectSources(listOf(File(root, "InferredCallContextEarlier.java"),
            File(root, "InferredCallContextLater.java")), root)
        val result = analysis.result
        val source = result.calls.single { it.name.localName == "getQueryString" && it.location?.artifactLocation?.fileName?.endsWith("Earlier.java") == true }
        val target = result.calls.single { it.name.localName == "write" && it.location?.artifactLocation?.fileName?.endsWith("Later.java") == true }
        val walk = traverseDataflow(source, "forward", 1000, result, target)
        assertTrue(walk.witness.isEmpty())
        assertEquals("unknown", walk.assessment?.outcome)
        assertTrue(walk.assessment!!.relevantGaps.any { it.reason == "INFERRED_CALL_CONTEXT_MISMATCH" && it.relevance == "ON_RAW_TARGET_CONE" })
    }
}
