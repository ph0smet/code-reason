package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.BinaryOperator
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Construction
import de.fraunhofer.aisec.cpg.graph.expressions.Expression
import de.fraunhofer.aisec.cpg.graph.expressions.Literal
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.New
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

data class JavaStringBuilderSummaryStats(val edgesAdded: Int, val buildersSkipped: Int)

/** Carries a local builder's constructor input through proven content-preserving operations. */
fun addJavaStringBuilderSummaries(result: TranslationResult): JavaStringBuilderSummaryStats {
    val memberCalls = result.nodes.filterIsInstance<MemberCall>()
    val allCalls = result.nodes.filterIsInstance<Call>()
    val assignments = result.nodes.filterIsInstance<Assign>()
    var added = 0
    var skipped = 0

    fun rootVariable(expression: Expression?): Variable? = when (expression) {
        is Reference -> expression.refersTo as? Variable
        is MemberCall -> if (expression.name.localName == "append") rootVariable(expression.base) else null
        else -> null
    }

    fun builderLength(expression: Expression?, variable: Variable): Boolean {
        val call = expression as? MemberCall ?: return false
        return call.name.localName == "length" && call.arguments.isEmpty() &&
            (call.base as? Reference)?.refersTo === variable
    }

    fun safeSuffixReplace(call: MemberCall, operations: List<MemberCall>, variable: Variable): Boolean {
        if (call.arguments.size != 3 || call.arguments[2] !is Literal<*>) return false
        val start = call.arguments[0] as? BinaryOperator ?: return false
        if (start.operatorCode != "-" || !builderLength(start.lhs, variable) ||
            !builderLength(call.arguments[1], variable)) return false
        val suffixLengthCall = start.rhs as? MemberCall ?: return false
        if (suffixLengthCall.name.localName != "length" || suffixLengthCall.arguments.isNotEmpty()) return false
        val suffixLength = ((suffixLengthCall.base as? Literal<*>)?.value as? String)?.length ?: return false
        val replaceLine = call.location?.region?.startLine ?: return false
        return operations.any { earlier ->
            earlier.name.localName == "append" &&
                earlier.location?.region?.startLine?.let { it < replaceLine } == true &&
                ((earlier.arguments.singleOrNull() as? Literal<*>)?.value as? String)
                    ?.let { it.length >= suffixLength } == true
        }
    }

    for (variable in result.nodes.filterIsInstance<Variable>()) {
        val file = variable.location?.artifactLocation?.sourcePath ?: continue
        if (!file.endsWith(".java")) continue
        val construction = (variable.initializer as? New)?.initializer as? Construction ?: continue
        if (construction.type.name.toString() != "java.lang.StringBuilder" || construction.arguments.size != 1) continue
        val owner = enclosingFunction(variable) ?: continue
        val start = variable.location?.region?.startLine ?: continue
        val conversions = memberCalls.filter { call ->
            call.name.localName == "toString" && call.location?.artifactLocation?.sourcePath == file &&
                enclosingFunction(call) === owner && rootVariable(call.base) === variable &&
                call.location?.region?.startLine?.let { it > start } == true
        }
        for (conversion in conversions) {
            val end = conversion.location?.region?.startLine ?: continue
            val operations = memberCalls.filter { call ->
                call.location?.artifactLocation?.sourcePath == file && enclosingFunction(call) === owner &&
                    call.location?.region?.startLine?.let { it in (start + 1)..end } == true &&
                    rootVariable(call.base) === variable
            }
            if (operations.size > 100 || operations.any { call ->
                    call.name.localName !in setOf("append", "length", "toString", "replace") ||
                        (call.name.localName == "replace" && !safeSuffixReplace(call, operations, variable))
                }) {
                skipped++
                continue
            }
            val reassigned = assignments.any { assignment ->
                assignment.location?.artifactLocation?.sourcePath == file && enclosingFunction(assignment) === owner &&
                    assignment.location?.region?.startLine?.let { it in (start + 1)..end } == true &&
                    assignment.lhs.any { it is Reference && it.refersTo === variable }
            }
            val escaped = allCalls.any { call ->
                call.location?.artifactLocation?.sourcePath == file && enclosingFunction(call) === owner &&
                    call.location?.region?.startLine?.let { it in (start + 1)..end } == true &&
                    call.arguments.any { it is Reference && it.refersTo === variable }
            }
            if (reassigned || escaped) { skipped++; continue }
            val input = construction.arguments[0]
            if (conversion !in input.nextDFG) {
                val edge = Dataflow(input, conversion, FullDataflowGranularity, false)
                edge.labels = setOf("code-reason:java-stringbuilder-content")
                input.nextDFGEdges.add(edge)
                added++
            }
        }
    }
    return JavaStringBuilderSummaryStats(added, skipped)
}
