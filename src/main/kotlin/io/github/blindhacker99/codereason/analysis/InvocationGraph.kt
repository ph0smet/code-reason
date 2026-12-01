package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.functions

/** CPG's calls/callees shortcuts include nested function bodies in the AST subtree. */
val Function.ownedCalls: List<Call>
    get() = calls.filter { enclosingFunction(it) === this }

val Function.invokedFunctions: Set<Function>
    get() = ownedCalls.flatMap { it.invokes }.toSet()

fun TranslationResult.invocationCallersOf(target: Function): List<Function> =
    functions.filter { target in it.invokedFunctions }
