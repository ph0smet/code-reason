package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.functions

/** CPG's calls/callees shortcuts include nested function bodies in the AST subtree. */
val Function.ownedCalls: List<Call>
    get() = calls.filter { enclosingFunction(it) === this }

/** Raw CPG targets for analyses that do not opt into navigation refinements. */
val Function.invokedFunctions: Set<Function>
    get() = ownedCalls.flatMap { it.invokes }.toSet()

fun TranslationResult.invocationCallersOf(target: Function): List<Function> =
    functions.filter { target in it.invokedFunctions }

internal class NavigationInvocations(private val result: TranslationResult) {
    private val recovered by lazy { javaGenericFinalNavigation(result) }

    fun targets(call: Call): List<Function> = recovered[call]?.let { listOf(it) } ?: call.invokes
    fun resolution(call: Call): String? = JAVA_GENERIC_FINAL_METHOD.takeIf { call in recovered }
    fun callees(owner: Function): Set<Function> = owner.ownedCalls.flatMap(::targets).toSet()
    fun callers(target: Function): List<Function> = result.functions.filter { target in callees(it) }
}
