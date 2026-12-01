package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import io.github.blindhacker99.codereason.model.AnalysisGap
import kotlinx.serialization.Serializable

@Serializable
data class QueryBudget(val name: String, val limit: Int, val used: Int, val exhausted: Boolean, val affectsAnswer: Boolean = true)

/** A scoped graph answer, never a proof of runtime impossibility. */
@Serializable
data class QueryAssessment(
    val outcome: String,
    val graph: String,
    val sourceNodeIds: List<String>,
    val targetNodeId: String,
    val witnessNodeIds: List<String>,
    val relevantGaps: List<AnalysisGap>,
    val incidentalGaps: List<AnalysisGap>,
    val budgets: List<QueryBudget>,
    val assumptions: List<String>,
    val explanation: String,
    val runtimeReachabilityProven: Boolean,
    val modelsUsed: List<SemanticModelReference> = emptyList(),
    val modelsConsidered: List<SemanticModelReference> = emptyList(),
)

internal val graphAssumptions = listOf(
    "Only the source files and edges in the current analysis are considered.",
    "External bodies are opaque unless represented by CPG edges or a labeled summary; unobserved callbacks and heap effects are outside this graph scope.",
    "Recognized dynamic calls and function-valued arguments remain uncertainty frontiers.",
    "A no-path answer applies to this graph under these assumptions, not to all runtime executions.",
)

internal fun assessment(
    graph: String,
    sources: List<Node>,
    target: Node,
    witness: List<Node>,
    relevant: List<AnalysisGap>,
    incidental: List<AnalysisGap>,
    budgets: List<QueryBudget>,
    extraAssumptions: List<String> = emptyList(),
    queryDisagreement: Boolean = false,
    modelDependencies: List<SemanticModelReference> = emptyList(),
    modelsConsidered: List<SemanticModelReference> = emptyList(),
): QueryAssessment {
    val outcome = when {
        witness.isNotEmpty() -> "witnessed_path"
        relevant.isNotEmpty() || budgets.any { it.exhausted && it.affectsAnswer } || queryDisagreement -> "unknown"
        else -> "no_path_in_analyzed_graph"
    }
    return QueryAssessment(outcome, graph, sources.map { it.id.toString() }, target.id.toString(),
        witness.map { it.id.toString() }, relevant, incidental, budgets, graphAssumptions + extraAssumptions,
        when (outcome) {
            "witnessed_path" -> "A path with observed edges connects the selected endpoints in this graph."
            "unknown" -> "No accepted witness was found; target-relevant uncertainty, a query disagreement, or a work limit prevents a scoped negative answer."
            else -> "No path connects the selected endpoints in the analyzed graph under the stated assumptions. Incidental gaps do not change this scoped answer."
        }, runtimeReachabilityProven = false, modelsUsed = modelDependencies, modelsConsidered = modelsConsidered)
}

internal fun gapAt(node: Node, reason: String) = AnalysisGap(node.id.toString(), reason,
    node.code?.take(160), node.location?.artifactLocation?.sourcePath, node.location?.region?.startLine)

internal val dynamicCallNames = setOf("invoke", "forName", "getMethod", "getDeclaredMethod", "loadClass",
    "__import__", "import_module", "getattr", "eval")

/** Visible dynamic/callback constructs cannot be dismissed as ordinary opaque library calls. */
internal fun hasUnboundedDynamicBoundary(call: Call): Boolean =
    call.name.localName in dynamicCallNames ||
        (call.name.localName == "exec" && call.language.javaClass.simpleName == "PythonLanguage") ||
        (call.callee as? Reference)?.refersTo is de.fraunhofer.aisec.cpg.graph.declarations.Parameter ||
        call.arguments.any { argument -> argument::class.simpleName?.contains("Lambda") == true }

internal fun callbackTargets(call: Call): Set<Function> = call.arguments.flatMap { argument ->
    argument.nodes.filterIsInstance<Reference>().filter { reference ->
        // A nested call's callee is an invocation, not a function passed as a value.
        (reference.astParent as? Call)?.callee !== reference
    }.mapNotNull { it.refersTo as? Function }
}.toSet()

internal fun hasDynamicOrCallbackBoundary(call: Call): Boolean =
    hasUnboundedDynamicBoundary(call) || callbackTargets(call).isNotEmpty()

internal fun callbackMayEnter(call: Call, targetFunctions: Set<Function>): Boolean =
    callbackTargets(call).any { callback -> callback in targetFunctions || callback.calls.any(::hasUnboundedDynamicBoundary) }
