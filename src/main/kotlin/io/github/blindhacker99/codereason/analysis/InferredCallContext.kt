package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.expressions.Call

/** Honor callsite metadata in walks; retain an inferred-caller fallback for unannotated paths. */
internal class InferredCallContext(result: TranslationResult) {
    data class State(
        val priorConcrete: Function? = null,
        val throughInferred: Boolean = false,
        val callStack: List<Call> = emptyList(),
    )

    var lastRejectionReason: String? = null
        private set
    val maxCallDepth = 64
    var maxObservedCallDepth = 0
        private set
    var callDepthLimited = false
        private set

    /** Reuse CPG's direction-aware edge operations, retaining immutable state per path. */
    fun advanceEdge(state: State, current: Node, edge: Dataflow, direction: AnalysisDirection): State? {
        lastRejectionReason = null
        var stack = state.callStack
        for (operation in direction.callStackOps(current, edge)) {
            when (operation) {
                is PushCall -> {
                    if (stack.size >= maxCallDepth) {
                        callDepthLimited = true
                        lastRejectionReason = "CALL_CONTEXT_DEPTH_LIMIT"
                        return null
                    }
                    stack = stack + operation.call
                    maxObservedCallDepth = maxOf(maxObservedCallDepth, stack.size)
                }
                is PopCall -> if (stack.isNotEmpty()) {
                    if (stack.last() !== operation.call) return null
                    stack = stack.dropLast(1)
                }
            }
        }
        return advance(state.copy(callStack = stack), direction.unwrapNextStepFromEdge(edge))
    }

    private val concreteCallRelations by lazy {
        result.calls.flatMap { call ->
            val caller = enclosingFunction(call) ?: return@flatMap emptyList()
            call.invokes.filterNot { it.isInferred }.map { target -> caller to target }
        }.toSet()
    }

    fun advance(state: State, node: Node): State? {
        val owner = (node as? Function) ?: enclosingFunction(node) ?: return state
        if (owner.isInferred) return state.copy(throughInferred = true)
        if (state.throughInferred && state.priorConcrete != null && state.priorConcrete !== owner &&
            (state.priorConcrete to owner) !in concreteCallRelations &&
            (owner to state.priorConcrete) !in concreteCallRelations) return null
        return State(owner, false, state.callStack)
    }

    fun crosses(path: List<Node>): Boolean {
        var state = State()
        for (node in path) state = advance(state, node) ?: return true
        return false
    }
}
