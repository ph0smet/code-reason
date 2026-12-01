package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import io.github.blindhacker99.codereason.model.AnalysisGap

/** A bounded walk over existing edges. The optional endpoint adds a scoped reachability assessment. */
data class DataflowTraversalResult(
    val reachable: List<Node>,
    val stoppedAt: List<AnalysisGap>,
    val truncated: Boolean,
    val inferredContextTransitionsSuppressed: Int = 0,
    val stoppedAtTruncated: Boolean = false,
    val witness: List<Node> = emptyList(),
    val assessment: QueryAssessment? = null,
    val witnessEdges: List<Dataflow> = emptyList(),
    val modelsTraversed: List<SemanticModelReference> = emptyList(),
)

/** Pass a result for the inferred-call guard; without one this walks the raw CPG DFG. */
fun traverseDataflow(
    start: Node,
    direction: String,
    maxNodes: Int,
    result: TranslationResult? = null,
    target: Node? = null,
): DataflowTraversalResult {
    require(maxNodes > 0) { "maxNodes must be positive" }
    require(direction == "forward" || direction == "backward") {
        "Direction must be 'forward' or 'backward'"
    }
    val analysisDirection = if (direction == "forward") Forward(GraphToFollow.DFG) else Backward(GraphToFollow.DFG)
    val maxStates = (maxNodes.toLong() * 8).coerceIn(1_000, 80_000).toInt()
    val maxEdges = maxStates * 8
    // Use the raw reverse graph: filtering this cone could hide precisely the uncertain
    // inferred transitions that need to remain relevant to a negative answer.
    val targetCone = linkedSetOf<Node>()
    val reverseQueue = ArrayDeque<Node>()
    if (target != null) { targetCone.add(target); reverseQueue.add(target) }
    var reverseEdges = 0
    while (reverseQueue.isNotEmpty() && targetCone.size < maxStates && reverseEdges < maxEdges) {
        val node = reverseQueue.removeFirst()
        val next = if (direction == "forward") node.prevDFG else node.nextDFG
        for (neighbor in next) {
            if (reverseEdges++ >= maxEdges || targetCone.size >= maxStates) break
            if (targetCone.add(neighbor)) reverseQueue.add(neighbor)
        }
    }
    val reverseTruncated = reverseQueue.isNotEmpty() || reverseEdges >= maxEdges || targetCone.size >= maxStates
    val targetConeIds = targetCone.map { it.id.toString() }.toHashSet()
    val targetOwner = target?.let(::enclosingFunction)
    val targetFunctions = targetCone.mapNotNull(::enclosingFunction).toSet()

    data class Visit(val node: Node, val context: InferredCallContext.State?)
    val filter = result?.let(::InferredCallContext)
    val first = Visit(start, filter?.advance(InferredCallContext.State(), start))
    val parents = linkedMapOf<Visit, Visit?>(first to null)
    val parentEdges = linkedMapOf<Visit, Dataflow>()
    val queue = ArrayDeque<Visit>()
    queue.add(first)
    val reachable = linkedSetOf<Node>()
    val gaps = linkedMapOf<String, AnalysisGap>()
    val relevant = linkedMapOf<String, AnalysisGap>()
    val incidental = linkedMapOf<String, AnalysisGap>()
    var gapsTruncated = false
    var relevantTruncated = false
    var incidentalTruncated = false
    fun addGap(gap: AnalysisGap, node: Node) {
        if (gap.nodeId !in gaps) {
            if (gaps.size < 100) gaps[gap.nodeId] = gap else gapsTruncated = true
        }
        if (target == null) return
        val call = node as? Call
        val relevance = when {
            gap.relevance != null -> gap.relevance
            gap.nodeId in targetConeIds -> "ON_RAW_TARGET_CONE"
            call != null && hasUnboundedDynamicBoundary(call) -> "DYNAMIC_TARGET_NOT_BOUNDED"
            call != null && callbackMayEnter(call, targetFunctions) -> "CALLBACK_CANDIDATE_ON_TARGET_CONE"
            call != null && gap.reason == "DECLARED_DISPATCH_WITHOUT_BODY" -> if (declaredDispatchMayEnter(call, targetFunctions))
                "DECLARED_OVERRIDE_CANDIDATE_ON_TARGET_CONE" else null
            call != null && targetOwner != null && (targetOwner in call.invokes ||
                call.name.localName == targetOwner.name.localName) -> "MISSING_BODY_MAY_ENTER_TARGET_FUNCTION"
            else -> null
        }
        val destination = if (relevance != null) relevant else incidental
        if (relevance != null) incidental.remove(gap.nodeId)
        else if (gap.nodeId in relevant) return
        if (gap.nodeId !in destination) {
            if (destination.size < 100) destination[gap.nodeId] = gap.copy(
                relevance = relevance ?: "OUTSIDE_TARGET_CONE_UNDER_OPAQUE_EXTERNAL_SCOPE")
            else if (relevance != null) relevantTruncated = true else incidentalTruncated = true
        }
    }
    var witness: List<Node> = emptyList()
    var witnessEdges: List<Dataflow> = emptyList()
    var suppressed = 0
    var visitedStates = 0
    var exploredEdges = 0
    var stateLimit = false
    while (queue.isNotEmpty() && reachable.size < maxNodes && visitedStates < maxStates && exploredEdges < maxEdges) {
        val visit = queue.removeFirst()
        val (current, context) = visit
        visitedStates++
        if (current != start) reachable.add(current)
        if (current == target && witness.isEmpty()) {
            val chain = generateSequence(visit) { parents[it] }.toList().asReversed()
            witness = chain.map { it.node }
            witnessEdges = chain.drop(1).map { parentEdges.getValue(it) }
        }
        val neighbors = if (direction == "forward") current.nextDFG else current.prevDFG
        // Preserve the untargeted traversal's legacy dead-end diagnostics. Endpoint
        // queries also inspect calls with continuations, where a missing body matters.
        if (target != null || (neighbors.isEmpty() && direction == "forward")) {
            classifyGap(current)?.let { addGap(it, current) }
        }
        val edges = if (direction == "forward") current.nextDFGEdges else current.prevDFGEdges
        for (edge in edges) {
            if (exploredEdges++ >= maxEdges) break
            val neighbor = analysisDirection.unwrapNextStepFromEdge(edge)
            val nextContext = if (filter != null && context != null) filter.advanceEdge(context, current, edge, analysisDirection) else context
            if (filter != null && nextContext == null) {
                suppressed++
                addGap(gapAt(neighbor, filter.lastRejectionReason ?: "INFERRED_CALL_CONTEXT_MISMATCH"), neighbor)
                continue
            }
            val next = Visit(neighbor, nextContext)
            if (next !in parents) {
                if (parents.size >= maxStates) { stateLimit = true; continue }
                parents[next] = visit
                parentEdges[next] = edge
                queue.add(next)
            }
        }
    }
    val truncated = queue.isNotEmpty() || stateLimit || exploredEdges >= maxEdges || filter?.callDepthLimited == true
    val aliasFrontiers = if (target != null && result != null) {
        val sourceCone = if (direction == "forward") reachable + start else targetCone
        val sinkCone = if (direction == "forward") targetCone else reachable + start
        localAliasFrontiers(sourceCone, sinkCone, maxStates).also { frontiers ->
            frontiers.gaps.forEach { addGap(it, start) }
        }
    } else null
    val provenanceEdges = if (target != null) (reachable + targetCone + start).asSequence()
        .flatMap { it.nextDFGEdges.asSequence() }.take(maxEdges + 1).toList() else emptyList()
    val consideredModels = (provenanceEdges.take(maxEdges).flatMap(::modelsForEdge) +
        (reachable + targetCone + start).filterIsInstance<Call>().flatMap(::dispatchRefinementModels)).distinct()
    val budgets = listOfNotNull(
        aliasFrontiers?.budget,
        QueryBudget("model_provenance_edges", maxEdges, minOf(provenanceEdges.size, maxEdges), provenanceEdges.size > maxEdges, affectsAnswer = false),
        QueryBudget("reachable_nodes", maxNodes, reachable.size, truncated && reachable.size >= maxNodes),
        QueryBudget("call_context_depth", filter?.maxCallDepth ?: 64, filter?.maxObservedCallDepth ?: 0, filter?.callDepthLimited == true),
        QueryBudget("context_states", maxStates, visitedStates, stateLimit || (truncated && visitedStates >= maxStates)),
        QueryBudget("forward_edges", maxEdges, exploredEdges, exploredEdges >= maxEdges),
        QueryBudget("target_cone_nodes", maxStates, targetCone.size, reverseTruncated && targetCone.size >= maxStates),
        QueryBudget("target_cone_edges", maxEdges, reverseEdges, reverseTruncated && reverseEdges >= maxEdges),
        QueryBudget("relevant_gap_records", 100, relevant.size, relevantTruncated),
        // Dropping incidental diagnostics cannot invalidate an otherwise complete scoped answer.
        QueryBudget("incidental_gap_records", 100, incidental.size, incidentalTruncated, affectsAnswer = false),
    )
    return DataflowTraversalResult(reachable.toList(), gaps.values.toList(), truncated,
        suppressed, gapsTruncated || incidentalTruncated, witness,
        target?.let { assessment("cpg_dfg_$direction", listOf(start), it, witness,
            relevant.values.toList(), incidental.values.toList(), budgets,
            listOf(if (result != null) "Callsite push/pop contexts on CPG edges are honored, with a conservative inferred-caller guard when context is missing."
                else "Raw CPG data-flow edges are traversed without code-reason's inferred-call guard."),
            modelDependencies = witnessEdges.flatMap(::modelsForEdge).distinct(),
            modelsConsidered = consideredModels) }, witnessEdges, parentEdges.values.flatMap(::modelsForEdge).distinct())
}

private fun classifyGap(node: Node): AnalysisGap? {
    val call = node as? Call ?: return null
    val reason = when {
        hasDynamicOrCallbackBoundary(call) -> "DYNAMIC_OR_CALLBACK_CALL"
        call.invokes.isEmpty() -> "UNRESOLVED_CALL"
        call.invokes.all { it.isInferred } -> "INFERRED_CALL_WITHOUT_BODY"
        hasDeclaredBodylessTarget(call) -> "DECLARED_DISPATCH_WITHOUT_BODY"
        else -> return null
    }
    return gapAt(call, reason)
}
