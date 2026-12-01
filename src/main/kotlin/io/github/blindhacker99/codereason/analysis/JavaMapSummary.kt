package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Literal
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

data class JavaMapSummaryStats(val edgesAdded: Int, val unsupportedOperations: Int)

/** Tracks literal-key put/get flows for a simple local, initially empty Java map. */
fun addJavaLocalMapSummaries(result: TranslationResult): JavaMapSummaryStats {
    val calls = result.nodes.filterIsInstance<MemberCall>()
    val allCalls = result.nodes.filterIsInstance<Call>()
    val assignments = result.nodes.filterIsInstance<Assign>()
    val constructorPattern = Regex("""^new(?:[\w.]+\.)?(?:HashMap|LinkedHashMap|TreeMap)(?:<[^>]*>)?\(\)$""")
    var added = 0
    var unsupported = 0

    for (variable in result.nodes.filterIsInstance<Variable>()) {
        val file = variable.location?.artifactLocation?.sourcePath ?: continue
        if (!file.endsWith(".java")) continue
        val initializer = variable.initializer?.code?.filterNot(Char::isWhitespace).orEmpty()
        if (!constructorPattern.matches(initializer)) continue
        val block = nearestBlock(variable) ?: continue
        val owner = enclosingFunction(variable)
        val name = variable.name.localName
        val line = variable.location?.region?.startLine ?: continue
        val reassignment = assignments.asSequence().filter { assignment ->
            assignment.location?.artifactLocation?.sourcePath == file &&
                assignment.location?.region?.startLine?.let { it > line } == true &&
                enclosingFunction(assignment) == owner &&
                Regex("""^\s*${Regex.escape(name)}\s*=""").containsMatchIn(assignment.code.orEmpty())
        }.mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val escape = allCalls.asSequence().filter { call ->
            call.location?.artifactLocation?.sourcePath == file &&
                call.location?.region?.startLine?.let { it > line } == true &&
                enclosingFunction(call) == owner &&
                call.arguments.any { argument -> argument is Reference && argument.name.localName == name }
        }.mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val stopLine = minOf(reassignment, escape)
        if (stopLine != Int.MAX_VALUE) unsupported++
        val operations = calls.filter { call ->
            call.location?.artifactLocation?.sourcePath == file &&
                call.location?.region?.startLine?.let { it > line && it < stopLine } == true &&
                nearestBlock(call) == block &&
                (call.base as? Reference)?.name?.localName == name
        }.sortedWith(compareBy({ it.location?.region?.startLine ?: Int.MAX_VALUE },
            { it.location?.region?.startColumn ?: Int.MAX_VALUE }))
        if (operations.size > 100) { unsupported++; continue }

        val values = mutableMapOf<String, Node>()
        for (call in operations) {
            fun key(): String? {
                val literal = call.arguments.firstOrNull() as? Literal<*> ?: return null
                return literal.value as? String
            }
            when (call.name.localName) {
                "put" -> {
                    val literal = key()
                    val value = call.arguments.getOrNull(1)
                    if (literal == null || value == null) { unsupported++; break }
                    values[literal] = value
                }
                "get" -> {
                    val literal = key()
                    if (literal == null) { unsupported++; break }
                    val value = values[literal] ?: continue
                    if (call !in value.nextDFG) {
                        val edge = Dataflow(value, call, FullDataflowGranularity, false)
                        edge.labels = setOf("code-reason:java-local-map-key")
                        value.nextDFGEdges.add(edge)
                        added++
                    }
                }
                "remove" -> {
                    val literal = key()
                    if (literal == null) { unsupported++; break }
                    values.remove(literal)
                }
                "clear" -> values.clear()
                "containsKey", "size", "isEmpty" -> Unit
                else -> { unsupported++; break }
            }
        }
    }
    return JavaMapSummaryStats(added, unsupported)
}
