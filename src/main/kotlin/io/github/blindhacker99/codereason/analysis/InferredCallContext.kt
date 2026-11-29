package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function

/** Reject a return from an inferred library body into an unrelated concrete caller. */
internal class InferredCallContext(result: TranslationResult) {
    data class State(val priorConcrete: Function? = null, val throughInferred: Boolean = false)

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
        return State(owner, false)
    }

    fun crosses(path: List<Node>): Boolean {
        var state = State()
        for (node in path) state = advance(state, node) ?: return true
        return false
    }
}
