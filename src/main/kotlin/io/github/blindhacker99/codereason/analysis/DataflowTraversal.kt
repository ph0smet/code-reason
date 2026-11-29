package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import io.github.blindhacker99.codereason.model.AnalysisGap

/** A bounded walk over the CPG's existing data-flow edges, with explicit coverage diagnostics. */
data class DataflowTraversalResult(
    val reachable: List<Node>,
    val stoppedAt: List<AnalysisGap>,
    val truncated: Boolean,
    val inferredContextTransitionsSuppressed: Int = 0,
    val stoppedAtTruncated: Boolean = false,
)

/** Pass a result for context-aware agent queries; without one this walks the raw CPG DFG. */
fun traverseDataflow(
    start: Node,
    direction: String,
    maxNodes: Int,
    result: TranslationResult? = null,
): DataflowTraversalResult {
    require(maxNodes > 0) { "maxNodes must be positive" }
    require(direction == "forward" || direction == "backward") {
        "Direction must be 'forward' or 'backward'"
    }

    data class Visit(val node: Node, val context: InferredCallContext.State?)
    val filter = result?.let(::InferredCallContext)
    val startContext = filter?.advance(InferredCallContext.State(), start)
    val reachable = linkedSetOf<Node>()
    val gaps = linkedMapOf<String, AnalysisGap>()
    var gapsTruncated = false
    fun addGap(gap: AnalysisGap) {
        if (gap.nodeId in gaps) return
        if (gaps.size < 100) gaps[gap.nodeId] = gap else gapsTruncated = true
    }
    val first = Visit(start, startContext)
    val visited = mutableSetOf(first)
    val queue = ArrayDeque<Visit>()
    queue.add(first)
    val maxStates = (maxNodes.toLong() * 8).coerceIn(1_000, 80_000).toInt()
    var suppressed = 0
    var visitedStates = 0

    while (queue.isNotEmpty() && reachable.size < maxNodes && visitedStates < maxStates) {
        val (current, context) = queue.removeFirst()
        visitedStates++
        if (current != start) reachable.add(current)

        val neighbors = if (direction == "forward") current.nextDFG else current.prevDFG
        if (neighbors.isEmpty() && direction == "forward") {
            classifyForwardGap(current)?.let(::addGap)
        }
        for (neighbor in neighbors) {
            val nextContext = if (filter != null && context != null) filter.advance(context, neighbor) else context
            if (filter != null && nextContext == null) {
                suppressed++
                addGap(AnalysisGap(
                    nodeId = neighbor.id.toString(),
                    reason = "INFERRED_CALL_CONTEXT_MISMATCH",
                    code = neighbor.code?.take(160),
                    file = neighbor.location?.artifactLocation?.fileName,
                    line = neighbor.location?.region?.startLine,
                ))
                continue
            }
            val next = Visit(neighbor, nextContext)
            if (visited.add(next)) queue.add(next)
        }
    }

    return DataflowTraversalResult(
        reachable = reachable.toList(),
        stoppedAt = gaps.values.toList(),
        truncated = queue.isNotEmpty(),
        inferredContextTransitionsSuppressed = suppressed,
        stoppedAtTruncated = gapsTruncated,
    )
}

/** Only label call dead ends for which the missing model is visible in the CPG. */
private fun classifyForwardGap(node: Node): AnalysisGap? {
    val call = node as? Call ?: return null
    val reason = when {
        call.name.localName in setOf("invoke", "forName", "getMethod", "getDeclaredMethod") ->
            "REFLECTION_CALL_WITHOUT_DFG"
        call.invokes.isEmpty() -> "UNRESOLVED_CALL"
        call.invokes.all { it.isInferred } -> "INFERRED_CALL_WITHOUT_DFG"
        else -> return null
    }
    return AnalysisGap(
        nodeId = call.id.toString(),
        reason = reason,
        code = call.code?.take(160),
        file = call.location?.artifactLocation?.fileName,
        line = call.location?.region?.startLine,
    )
}
