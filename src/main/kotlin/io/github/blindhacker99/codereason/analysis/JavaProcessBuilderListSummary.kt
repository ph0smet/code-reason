package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Construction
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

data class JavaProcessBuilderListSummaryStats(val edgesAdded: Int, val constructorsSkipped: Int)

/** Carries direct local list additions into ProcessBuilder(List<String>) command construction. */
fun addJavaProcessBuilderListSummaries(result: TranslationResult): JavaProcessBuilderListSummaryStats {
    val calls = result.nodes.filterIsInstance<MemberCall>()
    val allCalls = result.nodes.filterIsInstance<Call>()
    val assignments = result.nodes.filterIsInstance<Assign>()
    val listConstructor = Regex("""^new(?:[\w.]+\.)?(?:ArrayList|LinkedList)(?:<[^>]*>)?\(\)$""")
    var added = 0
    var skipped = 0
    for (builder in result.nodes.filterIsInstance<Construction>()) {
        if (builder.location?.artifactLocation?.sourcePath?.endsWith(".java") != true ||
            builder.type.name.toString() != "java.lang.ProcessBuilder" || builder.arguments.size != 1) continue
        val argument = builder.arguments[0] as? Reference ?: continue
        val variable = argument.refersTo as? Variable ?: continue
        if (!listConstructor.matches(variable.initializer?.code?.filterNot(Char::isWhitespace).orEmpty())) continue
        val owner = enclosingFunction(builder) ?: continue
        if (enclosingFunction(variable) !== owner) continue
        val file = builder.location?.artifactLocation?.sourcePath
        val start = variable.location?.region?.startLine ?: continue
        val end = builder.location?.region?.startLine ?: continue
        val operations = calls.filter { call ->
            call.location?.artifactLocation?.sourcePath == file && enclosingFunction(call) === owner &&
                call.location?.region?.startLine?.let { it in (start + 1)..<end } == true &&
                (call.base as? Reference)?.refersTo === variable
        }.sortedWith(compareBy({ it.location?.region?.startLine ?: Int.MAX_VALUE },
            { it.location?.region?.startColumn ?: Int.MAX_VALUE }))
        if (operations.size > 100) { skipped++; continue }
        val reassigned = assignments.any { assignment ->
            assignment.location?.artifactLocation?.sourcePath == file && enclosingFunction(assignment) === owner &&
                assignment.location?.region?.startLine?.let { it in (start + 1)..<end } == true &&
                Regex("""^\s*${Regex.escape(variable.name.localName)}\s*=""").containsMatchIn(assignment.code.orEmpty())
        }
        val escaped = allCalls.any { call ->
            call.location?.artifactLocation?.sourcePath == file && enclosingFunction(call) === owner &&
                call.location?.region?.startLine?.let { it in (start + 1)..<end } == true &&
                call.arguments.any { it is Reference && it.refersTo === variable }
        }
        if (reassigned || escaped || operations.any { it.name.localName !in setOf("add", "size", "isEmpty") ||
                (it.name.localName == "add" && it.arguments.size != 1) }) { skipped++; continue }
        for (append in operations.filter { it.name.localName == "add" }) {
            val value = append.arguments.single()
            if (argument in value.nextDFG) continue
            val edge = Dataflow(value, argument, FullDataflowGranularity, false)
            edge.labels = setOf("code-reason:java-processbuilder-list-element")
            value.nextDFGEdges.add(edge)
            added++
        }
    }
    return JavaProcessBuilderListSummaryStats(added, skipped)
}
