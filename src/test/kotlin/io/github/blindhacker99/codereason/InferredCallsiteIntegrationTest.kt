package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.query.May
import de.fraunhofer.aisec.cpg.query.dataFlow
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import io.github.blindhacker99.codereason.analysis.traverseDataflow
import java.io.File
import kotlin.test.*

class InferredCallsiteIntegrationTest {
    @Test fun `Java inferred returns retain callsite context`() = checkLanguage("Returns.java")
    @Test fun `Python inferred returns retain callsite context`() = checkLanguage("returns.py")

    private fun checkLanguage(name: String) {
        val file = File("experiments/cpg-inferred-returns/fixtures/$name").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val result = analysis.result
            fun owner(node: Node) = generateSequence(node.astParent) { it.astParent }
                .filterIsInstance<Function>().firstOrNull()?.name?.localName
            for (scenario in listOf("tainted", "repeated")) {
                val source = result.functions.single { it.name.localName == scenario }.parameters.single()
                val local = result.calls.filter { it.name.localName == "decode" && owner(it) == scenario }
                    .minBy { it.location!!.region.startLine }
                val independent = result.calls.filter { it.name.localName == "decode" &&
                    owner(it) == if (scenario == "tainted") "clean" else "repeated" }
                    .maxBy { it.location!!.region.startLine }
                assertTrue(independent in traverseDataflow(source, "forward", 1000).reachable,
                    "The raw graph has a shared inferred-return path: $name/$scenario")
                assertFalse(dataFlow(startNode = source, direction = Forward(GraphToFollow.DFG),
                    type = May, scope = Interprocedural(), predicate = { it == independent }).value,
                    "CPG's default query rejects the mismatched callsite: $name/$scenario")
                val positive = traverseDataflow(source, "forward", 1000, result, local)
                assertEquals("witnessed_path", positive.assessment?.outcome)
                val negative = traverseDataflow(source, "forward", 1000, result, independent)
                assertTrue(negative.witness.isEmpty(), "code-reason must reject the invalid return: $name/$scenario")
                assertEquals("unknown", negative.assessment?.outcome)
                val reverse = traverseDataflow(independent, "backward", 1000, result, source)
                assertTrue(reverse.witness.isEmpty(), "The same guard applies backward: $name/$scenario")
            }
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }
}
