package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import io.github.blindhacker99.codereason.model.AnalysisGap
import kotlinx.serialization.Serializable

@Serializable
data class JavaDispatchRefinementReport(
    val modelId: String = "java-concrete-dispatch-refinement",
    val modelVersion: String = "1",
    val edgesRemoved: Int,
    val sites: List<AnalysisGap>,
    val sitesTruncated: Boolean,
)

/** Only refine when every candidate is either a concrete body or its overridden declaration. */
internal fun hasConcreteOverrideBodies(call: Call): Boolean {
    if (call.location?.artifactLocation?.sourcePath?.endsWith(".java") != true) return false
    val concrete = call.invokes.filter { !it.isInferred && it.body != null }
    val declarations = call.invokes.filter { !it.isInferred && it.body == null }
    return concrete.isNotEmpty() && declarations.isNotEmpty() && call.invokes.none { it.isInferred } &&
        declarations.all { declaration -> concrete.all { declaration in it.overrides } }
}

/**
 * CPG retains a generic argument/result shortcut for an interface declaration even when the
 * same site has concrete override bodies. Prefer those observed bodies in this graph scope.
 */
fun refineConcreteJavaDispatch(result: TranslationResult): JavaDispatchRefinementReport {
    var removed = 0
    val sites = mutableListOf<AnalysisGap>()
    for (call in result.calls.filter(::hasConcreteOverrideBodies)) {
        var atSite = 0
        for (argument in call.arguments) {
            val shortcuts = argument.nextDFGEdges.filter { it.end === call && it.functionSummary }
            for (edge in shortcuts) {
                if (argument.nextDFGEdges.remove(edge)) { removed++; atSite++ }
            }
        }
        val declarations = call.invokes.filter { it.body == null }.toSet()
        // The declaration also has an implicit parameter -> declaration -> call route.
        // Remove only its return at this resolved site, retaining all concrete body routes.
        for (edge in call.prevDFGEdges.filter { it.start in declarations }) {
            if (edge.start.nextDFGEdges.remove(edge)) { removed++; atSite++ }
        }
        if (atSite > 0) sites.add(gapAt(call, "ABSTRACT_DISPATCH_SHORTCUT_REPLACED_BY_CONCRETE_BODIES"))
    }
    return JavaDispatchRefinementReport(edgesRemoved = removed, sites = sites.take(100), sitesTruncated = sites.size > 100)
}

internal fun dispatchRefinementModels(call: Call): List<SemanticModelReference> =
    if (hasConcreteOverrideBodies(call)) listOf(SemanticModelReference("java-concrete-dispatch-refinement", "1", null)) else emptyList()
