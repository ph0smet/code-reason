package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import kotlinx.serialization.Serializable

@Serializable
data class CallGraphFunction(
    val nodeId: String,
    val name: String,
    val file: String?,
    val line: Int?,
)

@Serializable
data class CallGraphEdge(
    val callerId: String,
    val calleeId: String,
    val callSiteCode: String?,
    val callSiteFile: String?,
    val callSiteLine: Int?,
    val targetInferred: Boolean,
    val callSiteFound: Boolean,
    val resolution: String? = null,
)

@Serializable
data class UnresolvedCall(
    val ownerId: String,
    val code: String?,
    val file: String?,
    val line: Int?,
    val reason: String,
    val nodeId: String,
)

@Serializable
data class CallGraphSliceNode(
    val function: CallGraphFunction,
    val depth: Int,
    val via: CallGraphEdge?,
)

@Serializable
data class CallGraphSlice(
    val root: CallGraphFunction,
    val direction: String,
    val nodes: List<CallGraphSliceNode>,
    val unresolvedCalls: List<UnresolvedCall>,
    val truncated: Boolean,
    val assessment: QueryAssessment? = null,
)

@Serializable
data class CallPath(
    val functions: List<CallGraphFunction>,
    val edges: List<CallGraphEdge>,
)

@Serializable
data class CallPaths(
    val target: CallGraphFunction,
    val sourcesConsidered: List<CallGraphFunction>,
    val paths: List<CallPath>,
    val unresolvedCalls: List<UnresolvedCall>,
    val truncated: Boolean,
    val status: String,
    val assessment: QueryAssessment,
)

/** Bounded, source-located traversal of CPG call edges. No data-flow claim is implied. */
class CallGraphNavigator(private val result: TranslationResult) {
    private val invocations = NavigationInvocations(result)

    fun slice(root: Function, direction: String, maxDepth: Int, maxFunctions: Int, target: Function? = null): CallGraphSlice {
        require(direction == "forward" || direction == "backward") { "direction must be forward or backward" }
        require(maxDepth in 0..30) { "maxDepth must be between 0 and 30" }
        require(maxFunctions in 1..5_000) { "maxFunctions must be between 1 and 5000" }

        val seen = linkedMapOf(root to CallGraphSliceNode(info(root), 0, null))
        val queue = ArrayDeque<Function>()
        val gaps = linkedMapOf<String, UnresolvedCall>()
        queue.add(root)
        var truncated = false

        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            val depth = seen.getValue(current).depth
            unresolved(current).forEach { gaps[gapKey(it)] = it }
            val neighbors = neighbors(current, direction)
            for (neighbor in neighbors) {
                if (neighbor in seen) continue
                if (depth >= maxDepth || seen.size >= maxFunctions) {
                    truncated = true
                    continue
                }
                val edge = if (direction == "forward") edge(current, neighbor) else edge(neighbor, current)
                seen[neighbor] = CallGraphSliceNode(info(neighbor), depth + 1, edge)
                queue.add(neighbor)
            }
        }

        require(target == null || direction == "forward") { "A target selector requires a forward slice" }
        val endpointAssessment = target?.let {
            val pathAnswer = paths(listOf(root), it, maxDepth, 1, (maxFunctions * 20).coerceAtMost(100_000)).assessment
            val byId = seen.keys.associateBy { f -> f.id.toString() }
            val witness = if (it in seen) generateSequence(it) { f ->
                seen[f]?.via?.callerId?.let(byId::get)
            }.toList().asReversed() else emptyList()
            assessment(pathAnswer.graph, listOf(root), it, witness,
                pathAnswer.relevantGaps, pathAnswer.incidentalGaps,
                pathAnswer.budgets + QueryBudget("slice_functions_or_depth", maxFunctions, seen.size, truncated))
        }
        return CallGraphSlice(info(root), direction, seen.values.toList(), gaps.values.toList(), truncated, endpointAssessment)
    }

    fun paths(
        sources: List<Function>,
        target: Function,
        maxDepth: Int,
        maxPaths: Int,
        maxExploredEdges: Int,
    ): CallPaths {
        require(maxDepth in 0..30) { "maxDepth must be between 0 and 30" }
        require(maxPaths in 1..100) { "maxPaths must be between 1 and 100" }
        require(maxExploredEdges in 1..100_000) { "maxExploredEdges must be between 1 and 100000" }

        val found = mutableListOf<CallPath>()
        val gaps = linkedMapOf<String, UnresolvedCall>()
        var exploredEdges = 0
        var truncated = false
        var depthLimited = false
        var maxDepthObserved = 0

        fun visit(current: Function, chain: List<Function>) {
            maxDepthObserved = maxOf(maxDepthObserved, chain.size - 1)
            if (current == target) {
                if (found.size < maxPaths) {
                    found.add(CallPath(chain.map(::info), chain.zipWithNext().map { (a, b) -> edge(a, b) }))
                } else truncated = true
                return
            }
            unresolved(current).forEach { gaps[gapKey(it)] = it }
            val next = neighbors(current, "forward")
            for (callee in next) {
                if (callee in chain) continue
                if (chain.size - 1 >= maxDepth || found.size >= maxPaths || exploredEdges >= maxExploredEdges) {
                    truncated = true
                    if (chain.size - 1 >= maxDepth) depthLimited = true
                    continue
                }
                exploredEdges++
                visit(callee, chain + callee)
            }
        }

        val uniqueSources = sources.distinct().sortedWith(functionOrder)
        for (source in uniqueSources) {
            if (found.size >= maxPaths || exploredEdges >= maxExploredEdges) {
                truncated = true
                break
            }
            visit(source, listOf(source))
        }
        // Reverse call cone gives name candidates for unresolved calls. The answer is
        // explicitly scoped to opaque external bodies, not arbitrary hidden callbacks.
        val cone = linkedSetOf(target)
        val queue = ArrayDeque<Function>()
        queue.add(target)
        var reverseEdges = 0
        var reverseLimited = false
        while (queue.isNotEmpty() && !reverseLimited) {
            val current = queue.removeFirst()
            for (caller in neighbors(current, "backward")) {
                if (reverseEdges >= maxExploredEdges) { reverseLimited = true; break }
                reverseEdges++
                if (cone.add(caller)) queue.add(caller)
            }
        }
        val coneNames = cone.map { it.name.localName }.toSet()
        val callsById = result.calls.associateBy { it.id.toString() }
        val relevant = mutableListOf<io.github.blindhacker99.codereason.model.AnalysisGap>()
        val incidental = mutableListOf<io.github.blindhacker99.codereason.model.AnalysisGap>()
        val javaRelevance = JavaUncertaintyRelevance(result, invocations, maxExploredEdges)
        for (gap in gaps.values) {
            val call = callsById[gap.nodeId] ?: continue
            val relevance = when {
                hasUnboundedDynamicBoundary(call) -> "DYNAMIC_TARGET_NOT_BOUNDED"
                hasJavaFunctionValueBoundary(call) -> "JAVA_FUNCTION_VALUE_TARGET_NOT_BOUNDED"
                callbackMayEnter(call, cone) -> "CALLBACK_CANDIDATE_ON_TARGET_CONE"
                javaRelevance.handles(call) -> javaRelevance.relevance(call, cone)
                hasDeclaredBodylessTarget(call) -> if (declaredDispatchMayEnter(call, cone))
                    "DECLARED_OVERRIDE_CANDIDATE_ON_TARGET_CONE" else null
                call.name.localName in coneNames || call.invokes.any { it in cone } -> "CANDIDATE_ON_TARGET_CALL_CONE"
                else -> null
            }
            val located = gapAt(call, gap.reason).copy(relevance = relevance ?:
                "NO_TARGET_CANDIDATE_UNDER_OPAQUE_EXTERNAL_SCOPE")
            if (relevance != null) relevant.add(located) else incidental.add(located)
        }
        val budgets = listOf(
            QueryBudget("call_depth", maxDepth, maxDepthObserved, depthLimited),
            QueryBudget("explored_call_edges", maxExploredEdges, exploredEdges, truncated && exploredEdges >= maxExploredEdges),
            QueryBudget("returned_paths", maxPaths, found.size, truncated && found.size >= maxPaths),
            QueryBudget("reverse_call_edges", maxExploredEdges, reverseEdges, reverseLimited),
            javaRelevance.budget,
        )
        val witness = found.firstOrNull()?.functions?.mapNotNull { f ->
            result.functions.firstOrNull { it.id.toString() == f.nodeId }
        }.orEmpty()
        val graph = if (found.any { path -> path.edges.any { it.resolution != null } })
            "cpg_call_graph_with_derived_navigation" else "cpg_call_graph"
        val answer = assessment(graph, uniqueSources, target, witness, relevant, incidental, budgets,
            extraAssumptions = listOf("Source-local Java declaration candidates classify uncertainty only; they are not accepted call edges or selected runtime implementations."))
        val status = when (answer.outcome) {
            "witnessed_path" -> "found"
            "unknown" -> "incomplete"
            else -> "not_found"
        }
        return CallPaths(info(target), uniqueSources.map(::info), found, gaps.values.toList(), truncated, status, answer)
    }

    private fun neighbors(function: Function, direction: String): List<Function> =
        (if (direction == "forward") invocations.callees(function) else invocations.callers(function))
            .distinct()
            .sortedWith(functionOrder)

    private fun edge(caller: Function, callee: Function): CallGraphEdge {
        val callSite = caller.ownedCalls.firstOrNull { call -> invocations.targets(call).any { it == callee } }
        return CallGraphEdge(
            callerId = caller.id.toString(),
            calleeId = callee.id.toString(),
            callSiteCode = callSite?.code?.take(160),
            callSiteFile = callSite?.location?.artifactLocation?.sourcePath,
            callSiteLine = callSite?.location?.region?.startLine,
            targetInferred = callee.isInferred,
            callSiteFound = callSite != null,
            resolution = callSite?.let(invocations::resolution),
        )
    }

    private fun unresolved(owner: Function): List<UnresolvedCall> = owner.ownedCalls.mapNotNull { call ->
        val reason = when {
            invocations.resolution(call) != null -> return@mapNotNull null
            hasDynamicOrCallbackBoundary(call) || hasJavaFunctionValueBoundary(call) -> "DYNAMIC_OR_CALLBACK_CALL"
            call.invokes.isEmpty() -> "NO_TARGET"
            call.invokes.all { it.isInferred } -> "INFERRED_TARGET_ONLY"
            hasDeclaredBodylessTarget(call) -> "DECLARED_DISPATCH_WITHOUT_BODY"
            else -> return@mapNotNull null
        }
        UnresolvedCall(
            ownerId = owner.id.toString(),
            code = call.code?.take(160),
            file = call.location?.artifactLocation?.sourcePath,
            line = call.location?.region?.startLine,
            reason = reason,
            nodeId = call.id.toString(),
        )
    }

    private fun gapKey(gap: UnresolvedCall) = "${gap.ownerId}:${gap.file}:${gap.line}:${gap.code}"

    companion object {
        private val functionOrder = compareBy<Function>(
            { it.location?.artifactLocation?.sourcePath ?: "" },
            { it.location?.region?.startLine ?: Int.MAX_VALUE },
            { it.name.toString() },
            { it.id.toString() },
        )

        fun info(function: Function) = CallGraphFunction(
            nodeId = function.id.toString(),
            name = function.name.toString(),
            file = function.location?.artifactLocation?.sourcePath,
            line = function.location?.region?.startLine,
        )
    }
}
