package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Construction
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.nodes

data class JavaBinaryTransformSummaryStats(val edgesAdded: Int)

/** Bypasses incomplete inferred-call contexts for known content-preserving Java conversions. */
fun addJavaBinaryTransformSummaries(result: TranslationResult): JavaBinaryTransformSummaryStats {
    var added = 0
    for (call in result.nodes.filterIsInstance<Call>()) {
        if (call.location?.artifactLocation?.sourcePath?.endsWith(".java") != true) continue
        val input: Node = when {
            call is MemberCall && call.name.toString() == "java.lang.String.getBytes" &&
                call.arguments.isEmpty() -> call.base as? Node ?: continue
            call is MemberCall && call.name.toString() == "java.lang.String.substring" &&
                call.arguments.size in 1..2 -> call.base as? Node ?: continue
            call is MemberCall && call.name.toString() == "java.lang.String.split" &&
                call.arguments.size in 1..2 -> call.base as? Node ?: continue
            call is MemberCall && call.name.toString() == "java.lang.String.toCharArray" &&
                call.arguments.isEmpty() -> call.base as? Node ?: continue
            call.code?.trimStart()?.startsWith("org.apache.commons.codec.binary.Base64.encodeBase64(") == true &&
                call.arguments.size == 1 -> call.arguments[0]
            call.code?.trimStart()?.startsWith("org.apache.commons.codec.binary.Base64.decodeBase64(") == true &&
                call.arguments.size == 1 -> call.arguments[0]
            call.name.toString() == "java.net.URLDecoder.decode" && call.arguments.size == 2 ->
                call.arguments[0]
            call is Construction && call.type.name.toString() == "java.lang.String" &&
                call.arguments.size == 1 -> call.arguments[0]
            else -> continue
        }
        if (call in input.nextDFG) continue
        val edge = Dataflow(input, call, FullDataflowGranularity, false)
        edge.labels = setOf("code-reason:java-content-conversion")
        input.nextDFGEdges.add(edge)
        added++
    }
    return JavaBinaryTransformSummaryStats(added)
}
