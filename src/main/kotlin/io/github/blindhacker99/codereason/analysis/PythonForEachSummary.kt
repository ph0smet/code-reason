package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.AccessValues
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.ForEach
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

data class PythonForEachSummaryStats(val edgesAdded: Int, val loopsSkippedByBudget: Int)

/** Connects an iterable's loop variable to reads of that same declaration in a Python loop body. */
fun addPythonForEachSummaries(result: TranslationResult): PythonForEachSummaryStats {
    val references = result.nodes.filterIsInstance<Reference>()
    var added = 0
    var skipped = 0
    for (loop in result.nodes.filterIsInstance<ForEach>()) {
        if (loop.location?.artifactLocation?.sourcePath?.endsWith(".py") != true) continue
        val variable = loop.variable as? Reference ?: continue
        val declaration = variable.refersTo ?: continue
        val bodyReferences = references.asSequence().filter { ref ->
            ref !== variable && ref.refersTo === declaration && isInside(ref, loop)
        }.take(101).toList()
        if (bodyReferences.size > 100) { skipped++; continue }
        val firstWrite = bodyReferences.filter { it.access != AccessValues.READ }
            .mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        for (read in bodyReferences) {
            if (read.access == AccessValues.WRITE ||
                read.location?.region?.startLine?.let { it >= firstWrite } != false) continue
            if (read in variable.nextDFG) continue
            val edge = Dataflow(variable, read, FullDataflowGranularity, false)
            edge.labels = setOf("code-reason:python-foreach-element")
            variable.nextDFGEdges.add(edge)
            added++
        }
    }
    return PythonForEachSummaryStats(added, skipped)
}

private fun isInside(node: Node, loop: ForEach): Boolean =
    generateSequence(node.astParent) { it.astParent }.any { it === loop }
