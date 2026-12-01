package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

data class JavaServletParameterMapSummaryStats(val edgesAdded: Int, val mapsSkippedByMutation: Int)

/** A Servlet parameter map's string-array values remain request-controlled at each direct get. */
fun addJavaServletParameterMapSummaries(result: TranslationResult): JavaServletParameterMapSummaryStats {
    val calls = result.nodes.filterIsInstance<MemberCall>()
    val assignments = result.nodes.filterIsInstance<Assign>()
    var added = 0
    var skipped = 0
    for (variable in result.nodes.filterIsInstance<Variable>()) {
        val source = variable.initializer as? Call ?: continue
        if (source.location?.artifactLocation?.sourcePath?.endsWith(".java") != true ||
            source.name.toString() != "javax.servlet.http.HttpServletRequest.getParameterMap") continue
        val owner = enclosingFunction(variable) ?: continue
        val file = variable.location?.artifactLocation?.sourcePath
        val start = variable.location?.region?.startLine ?: continue
        val name = variable.name.localName
        val uses = calls.filter { call ->
            call.location?.artifactLocation?.sourcePath == file && enclosingFunction(call) === owner &&
                call.location?.region?.startLine?.let { it > start } == true &&
                (call.base as? Reference)?.refersTo === variable
        }.sortedWith(compareBy({ it.location?.region?.startLine ?: Int.MAX_VALUE },
            { it.location?.region?.startColumn ?: Int.MAX_VALUE }))
        if (uses.size > 100) { skipped++; continue }
        val reassignment = assignments.asSequence().filter { assignment ->
            assignment.location?.artifactLocation?.sourcePath == file && enclosingFunction(assignment) === owner &&
                assignment.location?.region?.startLine?.let { it > start } == true &&
                Regex("""^\s*${Regex.escape(name)}\s*=""").containsMatchIn(assignment.code.orEmpty())
        }.mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        for (call in uses) {
            val line = call.location?.region?.startLine ?: continue
            if (line >= reassignment) { skipped++; break }
            if (call.name.localName in setOf("isEmpty", "size", "containsKey")) continue
            if (call.name.localName != "get" || call.arguments.size != 1) { skipped++; break }
            if (call !in source.nextDFG) {
                val edge = Dataflow(source, call, FullDataflowGranularity, false)
                edge.labels = setOf("code-reason:java-servlet-parameter-map-value")
                source.nextDFGEdges.add(edge)
                added++
            }
        }
    }
    return JavaServletParameterMapSummaryStats(added, skipped)
}
