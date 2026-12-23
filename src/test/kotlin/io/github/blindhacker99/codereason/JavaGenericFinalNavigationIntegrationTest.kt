package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.functions
import io.github.blindhacker99.codereason.analysis.CallGraphNavigator
import io.github.blindhacker99.codereason.analysis.JAVA_GENERIC_FINAL_METHOD
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import io.github.blindhacker99.codereason.analysis.javaGenericFinalNavigation
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class JavaGenericFinalNavigationIntegrationTest {
    @Test
    fun `exact generic final edge is repaired only for invocation navigation`() {
        val root = File(javaClass.classLoader.getResource("fixtures/java/generic-navigation")!!.toURI())
        val result = analyzeProjectSources(root.walkTopDown().filter { it.extension == "java" }.toList(), root).result
        fun fn(suffix: String) = result.functions.single { !it.isInferred && it.name.toString().endsWith(suffix) }
        val origin = fn("MapWriter.encode")
        val adapter = fn("GenericAdapter.format")
        val unrelated = fn("OtherAdapter.format")
        val end = fn("OutputTree.get")
        val missing = result.calls.single { it.code == "adapter.format(item.getKey())" }
        val original = missing.invokes.single()
        assertTrue(original.isInferred)
        assertTrue(adapter === javaGenericFinalNavigation(result)[missing])
        assertSame(original, missing.invokes.single(), "navigation must not mutate CPG or dataflow")

        val nav = CallGraphNavigator(result)
        val repaired = nav.paths(listOf(origin), end, 6, 5, 600)
        assertEquals("witnessed_path", repaired.assessment.outcome)
        assertEquals("cpg_call_graph_with_derived_navigation", repaired.assessment.graph)
        val witness = repaired.paths.single()
        assertEquals(listOf(origin, adapter, end).map { it.id.toString() }, witness.functions.map { it.nodeId })
        assertEquals(JAVA_GENERIC_FINAL_METHOD, witness.edges.first().resolution)
        assertEquals("adapter.format(item.getKey())", witness.edges.first().callSiteCode)
        assertEquals(15, witness.edges.first().callSiteLine)
        assertFalse(witness.edges.first().targetInferred)
        assertEquals(null, witness.edges.last().resolution)

        val recovered = javaGenericFinalNavigation(result)
        assertFalse(recovered.keys.any { it.code == "adapter.ambiguous(item.getKey())" || it.code == "adapter.virtual(item.getKey())" })
        assertFalse(nav.paths(listOf(origin), unrelated, 6, 5, 600).paths.isNotEmpty())
        assertEquals("no_path_in_analyzed_graph", nav.paths(listOf(end), origin, 6, 5, 600).assessment.outcome)
    }
}
