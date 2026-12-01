package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Block
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

data class JavaListSummaryStats(val edgesAdded: Int, val unsupportedOperations: Int)

/** Adds exact-index element-to-get edges for simple local lists in one straight-line block. */
fun addJavaLocalListSummaries(result: TranslationResult): JavaListSummaryStats {
    val calls = result.nodes.filterIsInstance<MemberCall>()
    val assignments = result.nodes.filterIsInstance<Assign>()
    val allCalls = result.nodes.filterIsInstance<Call>()
    var edgesAdded = 0
    var unsupported = 0

    for (variable in result.nodes.filterIsInstance<Variable>()) {
        if (variable.location?.artifactLocation?.sourcePath?.endsWith(".java") != true) continue
        val initializer = variable.initializer?.code?.replace(" ", "").orEmpty()
        if (!Regex("""^new(?:[\w.]+\.)?(?:ArrayList|LinkedList)(?:<[^>]*>)?\(\)$""").matches(initializer)) continue
        val block = nearestBlock(variable) ?: continue
        val name = variable.name.localName
        val line = variable.location?.region?.startLine ?: continue
        val owner = enclosingFunction(variable)
        val file = variable.location?.artifactLocation?.sourcePath
        val reassignmentPattern = Regex("""^\s*${Regex.escape(name)}\s*=""")
        val reassignment = assignments.asSequence().filter { assignment ->
            assignment.location?.artifactLocation?.sourcePath == file &&
                assignment.location?.region?.startLine?.let { it > line } == true &&
                enclosingFunction(assignment) == owner &&
                reassignmentPattern.containsMatchIn(assignment.code.orEmpty())
        }.mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val escape = allCalls.asSequence().filter { call ->
            call.location?.artifactLocation?.sourcePath == file &&
                call.location?.region?.startLine?.let { it > line } == true &&
                enclosingFunction(call) == owner &&
                call.arguments.any { argument -> argument is Reference && argument.name.localName == name }
        }.mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val stopLine = minOf(reassignment, escape, firstLocalAliasEscapeLine(owner, name))
        if (stopLine != Int.MAX_VALUE) unsupported++
        val operations = calls.filter { call ->
            call.location?.artifactLocation?.sourcePath == variable.location?.artifactLocation?.sourcePath &&
                call.location?.region?.startLine?.let { it > line && it < stopLine } == true &&
                nearestBlock(call) == block &&
                (call.base as? Reference)?.name?.localName == name
        }.sortedWith(compareBy({ it.location?.region?.startLine ?: Int.MAX_VALUE },
            { it.location?.region?.startColumn ?: Int.MAX_VALUE }))
        if (operations.size > 100) { unsupported++; continue }

        val elements = mutableListOf<Node>()
        for (call in operations) {
            fun index(position: Int): Int? = call.arguments.getOrNull(position)?.code?.trim()?.toIntOrNull()
            when (call.name.localName) {
                "add" -> {
                    if (call.arguments.size == 1) {
                        elements.add(call.arguments[0])
                    } else if (call.arguments.size == 2) {
                        val at = index(0)
                        if (at == null || at !in 0..elements.size) { unsupported++; break }
                        elements.add(at, call.arguments[1])
                    } else { unsupported++; break }
                }
                "remove" -> {
                    val at = index(0)
                    if (at == null || at !in elements.indices) { unsupported++; break }
                    elements.removeAt(at)
                }
                "clear" -> elements.clear()
                "get" -> {
                    val at = index(0)
                    if (at == null || at !in elements.indices) { unsupported++; break }
                    val element = elements[at]
                    if (call !in element.nextDFG) {
                        val edge = Dataflow(element, call, FullDataflowGranularity, false)
                        edge.labels = setOf("code-reason:java-local-list-index")
                        element.nextDFGEdges.add(edge)
                        edgesAdded++
                    }
                }
                "size", "isEmpty", "contains" -> Unit
                else -> { unsupported++; break }
            }
        }
    }
    return JavaListSummaryStats(edgesAdded, unsupported)
}

internal fun nearestBlock(node: Node): Block? =
    generateSequence(node.astParent) { it.astParent }.filterIsInstance<Block>().firstOrNull()
