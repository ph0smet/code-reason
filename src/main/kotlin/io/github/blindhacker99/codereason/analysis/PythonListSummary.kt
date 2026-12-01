package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.nodes
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference

data class PythonListSummaryStats(val edgesAdded: Int, val callsSkippedByBudget: Int)

/** Models a local Python list append as a may-flow to later uses of that same list. */
fun addPythonListAppendSummaries(result: TranslationResult): PythonListSummaryStats {
    val references = result.nodes.filterIsInstance<Reference>()
    val mutations = result.nodes.filterIsInstance<MemberCall>()
    val assignments = result.nodes.filterIsInstance<Assign>()
    var edgesAdded = 0
    var skipped = 0

    for (append in mutations.filter { it.name.localName == "append" &&
        it.location?.artifactLocation?.sourcePath?.endsWith(".py") == true }) {
        val base = append.base as? Reference ?: continue
        val argument = append.arguments.firstOrNull() ?: continue
        val line = append.location?.region?.startLine ?: continue
        val file = append.location?.artifactLocation?.sourcePath ?: continue
        val owner = enclosingFunction(append) ?: continue
        val name = base.name.localName
        val reassignmentPattern = Regex("""^\s*${Regex.escape(name)}\s*(?:=|\+=|\*=)""")
        val nextMutation = mutations.asSequence().filter { it != append && enclosingFunction(it) == owner &&
            it.location?.artifactLocation?.sourcePath == file &&
            it.location?.region?.startLine?.let { at -> at > line } == true &&
            it.name.localName in setOf("clear", "pop", "remove") &&
            (it.base as? Reference)?.name?.localName == name }
            .mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val nextAssignment = assignments.asSequence().filter { enclosingFunction(it) == owner &&
            it.location?.artifactLocation?.sourcePath == file &&
            it.location?.region?.startLine?.let { at -> at > line } == true &&
            reassignmentPattern.containsMatchIn(it.code.orEmpty()) }
            .mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val stopLine = minOf(nextMutation, nextAssignment, firstLocalAliasEscapeLine(owner, name))
        val laterUses = references.asSequence().filter { reference ->
            reference != base && reference.name.localName == name &&
                reference.location?.artifactLocation?.sourcePath == file &&
                reference.location?.region?.startLine?.let { at -> at > line && at < stopLine } == true &&
                enclosingFunction(reference) == owner
        }.take(101).toList()
        if (laterUses.size > 100) {
            skipped++
            continue
        }
        for (use in laterUses) {
            if (use in argument.nextDFG) continue
            val edge = Dataflow(argument, use, FullDataflowGranularity, false)
            edge.labels = setOf("code-reason:python-list-append")
            argument.nextDFGEdges.add(edge)
            edgesAdded++
        }
    }
    return PythonListSummaryStats(edgesAdded, skipped)
}

internal fun enclosingFunction(node: Node): Function? =
    generateSequence(node.astParent) { it.astParent }.filterIsInstance<Function>().firstOrNull()
