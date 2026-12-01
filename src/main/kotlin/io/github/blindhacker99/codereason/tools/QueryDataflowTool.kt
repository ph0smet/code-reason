package io.github.blindhacker99.codereason.tools

import io.github.blindhacker99.codereason.analysis.sourcePath

import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.passes.Description
import io.github.blindhacker99.codereason.analysis.traverseDataflow
import io.github.blindhacker99.codereason.analysis.QueryAssessment
import io.github.blindhacker99.codereason.analysis.SemanticModelReference
import io.github.blindhacker99.codereason.analysis.dataflowEdgeEvidence
import io.github.blindhacker99.codereason.model.DfgEdgeEvidence
import io.github.blindhacker99.codereason.model.AnalysisGap
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class QueryDataflowPayload(
    @Description("Precise value selector: sourceAnchorId, current-analysis nodeId, file+line, function parameter, or call argument. Prefer this over legacy fields.")
    val selector: DataflowSelector? = null,
    @Description("File path (or suffix) of the starting node.")
    val file: String? = null,
    @Description("Line number of the starting node.")
    val line: Int? = null,
    @Description("Exact node ID from the current analysis. Use when file and line have multiple nodes.")
    val nodeId: String? = null,
    @Description("Direction of data flow: forward (where does data go?) or backward (where does data come from?). Default: forward.")
    val direction: String? = null,
    @Description("Maximum number of nodes to return in the reachable set. Default: 50.")
    val maxNodes: Int? = null,
    @Description("Optional endpoint for a witnessed path, scoped no-path, or target-specific unknown assessment.")
    val targetSelector: DataflowSelector? = null,
)

@Serializable
data class DataflowNodeInfo(
    val nodeId: String,
    val sourceAnchorId: String?,
    val nodeType: String?,
    val code: String?,
    val file: String?,
    val line: Int?,
    val dfgNextCount: Int,
    val dfgPrevCount: Int,
)

@Serializable
data class QueryDataflowResult(
    val startNode: DataflowNodeInfo,
    val direction: String,
    val totalReachable: Int,
    val reachableNodes: List<DataflowNodeInfo>,
    val status: String,
    val stoppedAt: List<AnalysisGap>,
    val truncated: Boolean,
    val inferredContextTransitionsSuppressed: Int,
    val stoppedAtTruncated: Boolean,
    val assessment: QueryAssessment? = null,
    val witnessNodes: List<DataflowNodeInfo> = emptyList(),
    val witnessEdges: List<DfgEdgeEvidence> = emptyList(),
    val modelsTraversed: List<SemanticModelReference> = emptyList(),
)

fun Server.addQueryDataflowTool() {
    addTool<QueryDataflowPayload>(
        name = "reason_query_dataflow",
        description =
            "Query data flow reachability from a given code location. Shows all nodes reachable " +
                "via DFG edges in the specified direction. Use forward to see where data flows to " +
                "(e.g., from a source). Use backward to see where data comes from (e.g., into a sink). " +
                "Returns from inferred library bodies into unrelated concrete functions are excluded and reported as gaps. " +
                "Use targetSelector for a target-specific assessment and witnessed graph path. " +
                "Use selector for a sourceAnchorId, function parameter, or indexed call argument. Ambiguous selectors return JSON candidates. " +
                "Requires reason_analyze_project first. " +
                "A finished traversal describes the current CPG graph, not proof that an unmodeled flow is impossible.",
    ) { payload ->
        val result = requireAnalysisResult()
        val maxNodes = payload.maxNodes ?: 50
        require(maxNodes in 1..10_000) { "maxNodes must be between 1 and 10000" }
        val directionStr = (payload.direction ?: "forward").lowercase()
        require(payload.selector == null || (payload.file == null && payload.line == null && payload.nodeId == null)) {
            "Use selector or legacy file/line/nodeId fields, not both"
        }
        val selection = resolveDataflowSelector(
            result,
            payload.selector ?: DataflowSelector(nodeId = payload.nodeId, file = payload.file, line = payload.line),
            "start",
        )
        if (selection.issue != null) {
            return@addTool CallToolResult(content = listOf(TextContent(Json.encodeToString(selection.issue))))
        }
        val startNode = selection.node!!
        val targetSelection = payload.targetSelector?.let { resolveDataflowSelector(result, it, "target") }
        if (targetSelection?.issue != null) return@addTool CallToolResult(
            content = listOf(TextContent(Json.encodeToString(targetSelection.issue)))
        )
        val traversal = traverseDataflow(startNode, directionStr, maxNodes, result, targetSelection?.node)

        val startInfo = nodeToInfo(startNode)
        val reachableInfos = traversal.reachable
            .map { nodeToInfo(it) }
            .sortedWith(compareBy({ it.file }, { it.line ?: Int.MAX_VALUE }))

        val queryResult = QueryDataflowResult(
            startNode = startInfo,
            direction = directionStr,
            totalReachable = traversal.reachable.size,
            reachableNodes = reachableInfos,
            status = traversal.assessment?.outcome ?: if (traversal.truncated || traversal.stoppedAt.isNotEmpty()) "incomplete" else "finished",
            stoppedAt = traversal.stoppedAt,
            truncated = traversal.truncated,
            inferredContextTransitionsSuppressed = traversal.inferredContextTransitionsSuppressed,
            stoppedAtTruncated = traversal.stoppedAtTruncated,
            assessment = traversal.assessment,
            witnessNodes = traversal.witness.map(::nodeToInfo),
            witnessEdges = traversal.witnessEdges.map { dataflowEdgeEvidence(it.start, it.end, it) },
            modelsTraversed = traversal.modelsTraversed,
        )

        CallToolResult(content = listOf(TextContent(Json.encodeToString(queryResult))))
    }
}

/**
 * Find the best CPG node at a given file/line for data flow analysis.
 * Prefers Call nodes, then nodes with DFG edges.
 */
private fun nodeToInfo(node: Node): DataflowNodeInfo {
    return DataflowNodeInfo(
        nodeId = node.id.toString(),
        sourceAnchorId = sourceAnchorId(node),
        nodeType = node::class.simpleName,
        code = node.code?.take(100),
        file = node.location?.artifactLocation?.sourcePath,
        line = node.location?.region?.startLine,
        dfgNextCount = node.nextDFG.size,
        dfgPrevCount = node.prevDFG.size,
    )
}
