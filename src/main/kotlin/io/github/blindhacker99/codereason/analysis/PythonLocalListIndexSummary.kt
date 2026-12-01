package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.AccessValues
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.expressions.Subscription
import de.fraunhofer.aisec.cpg.graph.nodes

data class PythonLocalListIndexSummaryStats(val edgesAdded: Int, val unsupportedOperations: Int)

/** Tracks constant-index reads after append and pop on a local, initially empty Python list. */
fun addPythonLocalListIndexSummaries(result: TranslationResult): PythonLocalListIndexSummaryStats {
    val assignments = result.nodes.filterIsInstance<Assign>()
    val calls = result.nodes.filterIsInstance<MemberCall>()
    val allCalls = result.nodes.filterIsInstance<Call>()
    val reads = result.nodes.filterIsInstance<Subscription>()
    val emptyListAssignment = Regex("""^\s*([A-Za-z_]\w*)\s*=\s*\[\s*\]\s*$""")
    var added = 0
    var unsupported = 0

    for (initialize in assignments) {
        val file = initialize.location?.artifactLocation?.sourcePath ?: continue
        if (!file.endsWith(".py")) continue
        val name = emptyListAssignment.matchEntire(initialize.code.orEmpty())?.groupValues?.get(1) ?: continue
        val block = nearestBlock(initialize) ?: continue
        val owner = enclosingFunction(initialize) ?: continue
        val startLine = initialize.location?.region?.startLine ?: continue
        val reassignment = assignments.asSequence().filter { it !== initialize && nearestBlock(it) === block &&
            it.location?.region?.startLine?.let { at -> at > startLine } == true &&
            Regex("""^\s*${Regex.escape(name)}\s*=""").containsMatchIn(it.code.orEmpty()) }
            .mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val escape = allCalls.asSequence().filter { call ->
            enclosingFunction(call) === owner && call.location?.artifactLocation?.sourcePath == file &&
                call.location?.region?.startLine?.let { it > startLine } == true &&
                call.arguments.any { it is Reference && it.name.localName == name }
        }.mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val stopLine = minOf(reassignment, escape, firstLocalAliasEscapeLine(owner, name))
        if (stopLine != Int.MAX_VALUE) unsupported++
        val operations: List<Node> = (calls.filter { call ->
            nearestBlock(call) === block && call.location?.artifactLocation?.sourcePath == file &&
                call.location?.region?.startLine?.let { it > startLine && it < stopLine } == true &&
                (call.base as? Reference)?.name?.localName == name
        } + reads.filter { read ->
            nearestBlock(read) === block && read.location?.artifactLocation?.sourcePath == file &&
                read.location?.region?.startLine?.let { it > startLine && it < stopLine } == true &&
                (read.arrayExpression as? Reference)?.name?.localName == name
        }).sortedWith(compareBy({ it.location?.region?.startLine ?: Int.MAX_VALUE },
            { it.location?.region?.startColumn ?: Int.MAX_VALUE }))
        if (operations.size > 100) { unsupported++; continue }

        val elements = mutableListOf<Node>()
        fun index(node: Node?): Int? = node?.code?.trim()?.toIntOrNull()
        for (operation in operations) {
            when (operation) {
                is MemberCall -> when (operation.name.localName) {
                    "append" -> {
                        val value = operation.arguments.singleOrNull()
                        if (value == null) { unsupported++; break }
                        elements.add(value)
                    }
                    "pop" -> {
                        val at = if (operation.arguments.isEmpty()) elements.lastIndex else index(operation.arguments.singleOrNull())
                        if (at == null || at !in elements.indices) { unsupported++; break }
                        elements.removeAt(at)
                    }
                    "clear" -> elements.clear()
                    else -> { unsupported++; break }
                }
                is Subscription -> {
                    if (operation.access != AccessValues.READ) { unsupported++; break }
                    val at = index(operation.subscriptExpression)
                    if (at == null || at !in elements.indices) { unsupported++; break }
                    val value = elements[at]
                    if (operation !in value.nextDFG) {
                        val edge = Dataflow(value, operation, FullDataflowGranularity, false)
                        edge.labels = setOf("code-reason:python-local-list-index")
                        value.nextDFGEdges.add(edge)
                        added++
                    }
                }
            }
        }
    }
    return PythonLocalListIndexSummaryStats(added, unsupported)
}
