package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.expressions.Lambda
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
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
        witness.map { it.id.toString() }, relevant, incidental, budgets, graphAssumptions + extraAssumptions +
            if (modelsConsidered.any { it.id == "java-concrete-dispatch-refinement" })
                listOf("At resolved Java override sites, concrete bodies replace the bodyless declaration's generic result routes; unseen implementations remain outside this graph scope.") else emptyList(),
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

private fun isPythonBuiltinExec(call: Call): Boolean {
    if (call.name.localName != "exec" || call.language.javaClass.simpleName != "PythonLanguage") return false
    val reference = call.callee as? Reference ?: return false
    val declared = reference.refersTo as? Function
    if (declared != null && !declared.isInferred && declared.body != null) return false
    return (reference !is de.fraunhofer.aisec.cpg.graph.expressions.MemberAccess && call !is MemberCall) ||
        call.name.toString() == "builtins.exec" || reference.name.toString() == "builtins.exec"
}

/** Visible dynamic/callback constructs cannot be dismissed as ordinary opaque library calls. */
internal fun hasUnboundedDynamicBoundary(call: Call): Boolean =
    call.name.localName in dynamicCallNames ||
        isPythonBuiltinExec(call) ||
        (call.callee as? Reference)?.refersTo is de.fraunhofer.aisec.cpg.graph.declarations.Parameter

private fun functionValueTargets(value: Node?): Set<Function> = when (value) {
    is Lambda -> setOfNotNull(value.function)
    is Reference -> when (val declaration = value.refersTo) {
        is Function -> setOf(declaration)
        // One directly initialized local alias, not general points-to inference.
        is Variable -> when (val initial = declaration.initializer) {
            is Lambda -> setOfNotNull(initial.function)
            is Reference -> setOfNotNull(initial.refersTo as? Function)
            else -> emptySet()
        }
        else -> emptySet()
    }
    else -> emptySet()
}

internal fun callbackTargets(call: Call): Set<Function> = (call.arguments.flatMap { argument ->
    functionValueTargets(argument) +
    argument.nodes.filterIsInstance<Reference>().filter { reference ->
        // A nested call's callee is an invocation, not a function passed as a value.
        (reference.astParent as? Call)?.callee !== reference
    }.mapNotNull { it.refersTo as? Function }
} + if (call is MemberCall && call.name.localName in setOf("run", "call", "accept", "apply", "test", "get"))
    functionValueTargets(call.base) else functionValueTargets((call.callee as? Reference)?.takeIf { it.refersTo is Variable })).toSet()

internal fun hasDynamicOrCallbackBoundary(call: Call): Boolean =
    hasUnboundedDynamicBoundary(call) || callbackTargets(call).isNotEmpty()

internal fun callbackMayEnter(call: Call, targetFunctions: Set<Function>): Boolean =
    callbackTargets(call).any { callback -> callback in targetFunctions || callback.ownedCalls.any { nested ->
        hasUnboundedDynamicBoundary(nested) || nested.invokes.any { it in targetFunctions } ||
            (nested.invokes.isEmpty() || nested.invokes.all { it.isInferred }) &&
            targetFunctions.any { it.name.localName == nested.name.localName }
    } }

internal fun hasDeclaredBodylessTarget(call: Call): Boolean = !hasConcreteOverrideBodies(call) && call.invokes.any {
    !it.isInferred && it.body == null && it.location?.artifactLocation?.sourcePath?.endsWith(".java") == true
}

/** A known declaration constrains dispatch more tightly than an unresolved name alone. */
internal fun declaredDispatchMayEnter(call: Call, targetFunctions: Set<Function>): Boolean {
    val declarations = call.invokes.filter { !it.isInferred && it.body == null }.toSet()
    return targetFunctions.any { target -> target in declarations || target.overrides.any { it in declarations } }
}
