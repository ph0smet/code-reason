package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.declarations.Method
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.types.ObjectType
import de.fraunhofer.aisec.cpg.graph.types.ParameterizedType
import de.fraunhofer.aisec.cpg.graph.types.PointerType
import de.fraunhofer.aisec.cpg.graph.types.Type

/** A typed Function receiver is a value dispatch boundary, not an ordinary opaque library call. */
internal fun hasJavaFunctionValueBoundary(call: Call): Boolean =
    call is MemberCall && call.location?.artifactLocation?.sourcePath?.endsWith(".java") == true &&
        call.name.localName == "apply" && call.arguments.size == 1 &&
        call.base?.type?.name?.toString()?.substringBefore('<') == "java.util.function.Function"

/**
 * An accepted-edge reverse cone can stop at consecutive CPG resolution gaps. Look through
 * source-local candidate declarations solely to decide whether a collected gap is relevant.
 * These are NOT invokes, navigation edges, dispatch resolutions, or data-flow summaries.
 * Erasure is an overapproximation here; it cannot justify a witnessed path.
 */
internal class JavaUncertaintyRelevance(
    result: TranslationResult,
    private val invocations: NavigationInvocations,
    private val limit: Int,
) {
    private val records = result.records.filter { !it.isInferred && isJava(it) }.associateBy { it.name.toString() }
    private val methods = result.functions.filterIsInstance<Method>().filter { !it.isInferred && isJava(it) }
        .groupBy { it.name.localName to it.parameters.size }
    private val ancestors = mutableMapOf<String, Set<String>>()
    private val candidateCache = mutableMapOf<Call, List<Function>>()
    private var used = 0
    private var exhausted = false

    val budget get() = QueryBudget("java_uncertainty_work", limit, used, exhausted)

    fun handles(call: Call): Boolean = call is MemberCall && isJava(call) &&
        call.base?.type?.let(::erased) in records

    fun relevance(call: Call, acceptedTargetCone: Set<Function>): String? {
        val queue = ArrayDeque<Function>()
        queue.addAll(candidates(call))
        val seen = mutableSetOf<Function>()
        while (queue.isNotEmpty() && !exhausted) {
            if (!work()) break
            val current = queue.removeFirst()
            if (!seen.add(current)) continue
            if (current in acceptedTargetCone) return "JAVA_LOCAL_CANDIDATE_REACHES_TARGET_CONE"
            for (nested in current.ownedCalls) {
                if (!work()) break
                if (hasUnboundedDynamicBoundary(nested) || hasJavaFunctionValueBoundary(nested))
                    return "JAVA_LOCAL_CANDIDATE_REACHES_DYNAMIC_FRONTIER"
                if (callbackMayEnter(nested, acceptedTargetCone))
                    return "JAVA_LOCAL_CANDIDATE_REACHES_CALLBACK_FRONTIER"
                queue.addAll(invocations.targets(nested))
                if (unresolved(nested)) queue.addAll(candidates(nested))
            }
        }
        return if (exhausted) "JAVA_LOCAL_CANDIDATE_SEARCH_INCOMPLETE" else null
    }

    private fun candidates(call: Call): List<Function> = candidateCache.getOrPut(call) {
        if (!handles(call)) return@getOrPut emptyList()
        val member = call as MemberCall
        val receiver = erased(member.base!!.type)
        buildList {
            for (method in methods[call.name.localName to call.arguments.size].orEmpty()) {
                if (!work()) break
                val owner = method.recordDeclaration?.name?.toString() ?: continue
                // Virtual candidates include inherited declarations and source-known subtypes,
                // not a selected implementation. Static calls do not acquire subclass targets.
                if (method.isStatic == member.isStatic &&
                    (owner == receiver || !member.isStatic && (subtype(owner, receiver) || subtype(receiver, owner))) &&
                    method.parameters.zip(call.arguments).all { (parameter, argument) ->
                        !parameter.isVariadic && compatible(argument.type, parameter.type)
                    }) add(method)
            }
        }
    }

    private fun compatible(actual: Type, formal: Type): Boolean =
        erased(actual) == erased(formal) ||
            erased(actual) == "null" && !formal.isPrimitive &&
                (formal is ObjectType || formal is PointerType || formal is ParameterizedType) ||
            actual is ParameterizedType || formal is ParameterizedType ||
            // CPG can leave a library generic result as an unbound name such as E. It does
            // not justify selecting an overload, but must not exclude local candidates.
            actual is ObjectType && !actual.isPrimitive && !actual.name.isQualified() &&
                erased(actual) != "null" && actual.recordDeclaration?.isInferred != false ||
            subtype(erased(actual), erased(formal))

    private fun subtype(child: String, parent: String): Boolean = parent in ancestors.getOrPut(child) {
        val seen = linkedSetOf<String>()
        val queue = ArrayDeque<String>()
        queue.add(child)
        while (queue.isNotEmpty()) {
            val name = queue.removeFirst()
            if (seen.add(name)) records[name]?.superTypes?.mapTo(queue, ::erased)
        }
        seen
    }

    private fun unresolved(call: Call) = invocations.resolution(call) == null &&
        (call.invokes.isEmpty() || call.invokes.all { it.isInferred } || hasDeclaredBodylessTarget(call))

    private fun work(): Boolean {
        if (used >= limit) { exhausted = true; return false }
        used++
        return true
    }

    private fun erased(type: Type) = type.name.toString().substringBefore('<')
    private fun isJava(node: Node) = node.location?.artifactLocation?.sourcePath?.endsWith(".java") == true
}
