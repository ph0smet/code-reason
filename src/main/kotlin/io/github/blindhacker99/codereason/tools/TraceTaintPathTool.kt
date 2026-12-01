package io.github.blindhacker99.codereason.tools

import io.github.blindhacker99.codereason.analysis.sourcePath

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.passes.Description
import de.fraunhofer.aisec.cpg.query.May
import de.fraunhofer.aisec.cpg.query.dataFlow
import io.github.blindhacker99.codereason.analysis.MatchedNode
import io.github.blindhacker99.codereason.analysis.RawFinding
import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.ConfidenceScorer
import io.github.blindhacker99.codereason.analysis.InferredCallContext
import io.github.blindhacker99.codereason.analysis.traverseDataflow
import io.github.blindhacker99.codereason.analysis.QueryBudget
import io.github.blindhacker99.codereason.analysis.assessment
import io.github.blindhacker99.codereason.analysis.gapAt
import io.github.blindhacker99.codereason.catalog.TaintKind
import io.github.blindhacker99.codereason.catalog.TaintSpec
import io.github.blindhacker99.codereason.catalog.VulnClass
import io.github.blindhacker99.codereason.catalog.LanguageProfile
import io.github.blindhacker99.codereason.model.EvidenceChain
import io.github.blindhacker99.codereason.model.ReasoningInfo
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class TraceTaintPathPayload(
    @Description("Precise source selector: sourceAnchorId, current-analysis nodeId, file+line, function parameter, or call argument.")
    val sourceSelector: DataflowSelector? = null,
    @Description("Precise sink selector: sourceAnchorId, current-analysis nodeId, file+line, function parameter, or call argument.")
    val sinkSelector: DataflowSelector? = null,
    @Description("Source file path (e.g. src/main/java/com/example/Foo.java). Required with sourceLine, sinkFile, sinkLine.")
    val sourceFile: String? = null,
    @Description("Source line number (1-based) where tainted data originates.")
    val sourceLine: Int? = null,
    @Description("Sink file path where tainted data is consumed.")
    val sinkFile: String? = null,
    @Description("Sink line number (1-based) where tainted data is consumed.")
    val sinkLine: Int? = null,
    @Description("Exact source node ID from the current analysis. Use with sinkNodeId when a source line is ambiguous.")
    val sourceNodeId: String? = null,
    @Description("Exact sink node ID from the current analysis. Use with sourceNodeId when a sink line is ambiguous.")
    val sinkNodeId: String? = null,
    @Description("Optional shortcut: finding ID from a prior reason_scan_injections call. Use this only when replaying a scanner-reported finding; otherwise prefer source/sink coordinates.")
    val findingId: String? = null,
    @Description("Maximum CPG query node visits, including a local retry. Default: 20000; range 1-100000.")
    val maxQueryWork: Int? = null,
    @Description("Maximum diagnostic DFG nodes. Default: 5000; range 1-10000.")
    val maxDiagnosticNodes: Int? = null,
)

fun Server.addTraceTaintPathTool() {
    addTool<TraceTaintPathPayload>(
        name = "reason_trace_taint_path",
        description =
            "Trace the data-flow path between any two points in the code, returning every " +
                "intermediate step with code context. Use sourceSelector and sinkSelector for precise " +
                "function parameters, indexed call arguments, reusable source anchors, source locations, or exact node IDs. " +
                "Ambiguous selectors return structured JSON candidates. Use this whenever you know where " +
                "tainted data enters and where it is consumed, even if reason_scan_injections did " +
                "not flag the flow. As a shortcut, pass findingId to replay a scanner-reported " +
                "finding.",
    ) { payload ->
        val result = requireAnalysisResult()
        val chainBuilder = EvidenceChainBuilder()
        val queryWork = payload.maxQueryWork ?: 20_000
        val diagnosticNodes = payload.maxDiagnosticNodes ?: 5_000
        require(queryWork in 1..100_000 && diagnosticNodes in 1..10_000) { "Trace work limits are out of range" }

        if (payload.findingId != null) {
            require(payload.sourceSelector == null && payload.sinkSelector == null &&
                payload.sourceNodeId == null && payload.sinkNodeId == null &&
                payload.sourceFile == null && payload.sourceLine == null &&
                payload.sinkFile == null && payload.sinkLine == null) {
                "Use findingId or explicit source and sink selectors, not both"
            }
            val finding = lastScanFindings.find { it.id == payload.findingId }
                ?: throw IllegalArgumentException("Finding not found: ${payload.findingId}. Run reason_scan_injections first.")

            val sourceNode = result.nodes.find { it.id.toString() == finding.source.nodeId }
                ?: throw IllegalStateException("Source node no longer found: ${finding.source.nodeId}")
            val sinkNode = result.nodes.find { it.id.toString() == finding.sink.nodeId }
                ?: throw IllegalStateException("Sink node no longer found: ${finding.sink.nodeId}")

            val chain = traceAndBuildChain(sourceNode, sinkNode, finding.vulnClass, chainBuilder, result, queryWork, diagnosticNodes)
            CallToolResult(content = listOf(TextContent(Json.encodeToString(chain))))

        } else {
            require(payload.sourceSelector == null || (payload.sourceNodeId == null && payload.sourceFile == null && payload.sourceLine == null)) {
                "Use sourceSelector or legacy source fields, not both"
            }
            require(payload.sinkSelector == null || (payload.sinkNodeId == null && payload.sinkFile == null && payload.sinkLine == null)) {
                "Use sinkSelector or legacy sink fields, not both"
            }
            val source = resolveDataflowSelector(
                result,
                payload.sourceSelector ?: DataflowSelector(nodeId = payload.sourceNodeId,
                    file = payload.sourceFile, line = payload.sourceLine),
                "source",
            )
            if (source.issue != null) return@addTool CallToolResult(
                content = listOf(TextContent(Json.encodeToString(source.issue)))
            )
            val sink = resolveDataflowSelector(
                result,
                payload.sinkSelector ?: DataflowSelector(nodeId = payload.sinkNodeId,
                    file = payload.sinkFile, line = payload.sinkLine),
                "sink",
            )
            if (sink.issue != null) return@addTool CallToolResult(
                content = listOf(TextContent(Json.encodeToString(sink.issue)))
            )
            val chain = traceAndBuildChain(source.node!!, sink.node!!, "custom", chainBuilder, result, queryWork, diagnosticNodes)
            CallToolResult(content = listOf(TextContent(Json.encodeToString(chain))))
        }
    }
}

internal fun traceAndBuildChain(
    sourceNode: Node,
    sinkNode: Node,
    vulnClass: String,
    chainBuilder: EvidenceChainBuilder,
    result: TranslationResult? = null,
    maxQueryWork: Int = 20_000,
    maxDiagnosticNodes: Int = 5_000,
): EvidenceChain {
    require(maxQueryWork in 1..100_000 && maxDiagnosticNodes in 1..10_000)
    var queryVisits = 0
    var queryLimited = false
    fun stopForWork(): Boolean {
        if (queryVisits >= maxQueryWork) { queryLimited = true; return true }
        queryVisits++
        return false
    }
    var queryResult = dataFlow(
        startNode = sourceNode,
        direction = Forward(GraphToFollow.DFG),
        type = May,
        scope = Interprocedural(),
        earlyTermination = { stopForWork() },
        predicate = { it == sinkNode },
    )

    val context = result?.let(::InferredCallContext)
    var pathNodes = extractFirstPath(queryResult)
    var pathRejected = pathNodes != null && context?.crosses(pathNodes) == true
    if (pathRejected) {
        val sourceFile = sourceNode.location?.artifactLocation?.sourcePath
        if (sourceFile != null && sinkNode.location?.artifactLocation?.sourcePath == sourceFile) {
            val localResult = dataFlow(
                startNode = sourceNode,
                direction = Forward(GraphToFollow.DFG),
                type = May,
                scope = Interprocedural(),
                earlyTermination = { candidate ->
                    stopForWork() || candidate.location?.artifactLocation?.sourcePath?.let { it != sourceFile } == true
                },
                predicate = { it == sinkNode },
            )
            val localPath = extractFirstPath(localResult)
            if (localResult.value && localPath != null && context?.crosses(localPath) != true) {
                queryResult = localResult
                pathNodes = localPath
                pathRejected = false
            }
        }
    }
    val invalidWitness = pathNodes?.let { path -> path.firstOrNull() != sourceNode ||
        path.lastOrNull() != sinkNode || path.zipWithNext().any { (a, b) -> b !in a.nextDFG } } == true
    if (!queryResult.value || pathNodes == null || pathRejected || invalidWitness) {
        // A missing path is not an edge. Diagnose the observed DFG frontier, but do not
        // claim that an unflagged graph proves the absence of a source-to-sink flow.
        val diagnostics = traverseDataflow(sourceNode, "forward", maxDiagnosticNodes, result, sinkNode)
        val diagnosticAnswer = requireNotNull(diagnostics.assessment)
        val disagreement = queryResult.value || diagnostics.witness.isNotEmpty()
        val queryGap = if (disagreement) listOf(gapAt(sinkNode,
            if (pathRejected) "INFERRED_CALL_CONTEXT_MISMATCH" else "CPG_QUERY_WITNESS_UNAVAILABLE")) else emptyList()
        val answer = assessment("cpg_context_and_field_sensitive_dfg", listOf(sourceNode), sinkNode,
            emptyList(), diagnosticAnswer.relevantGaps + queryGap, diagnosticAnswer.incidentalGaps,
            diagnosticAnswer.budgets + QueryBudget("cpg_query_node_visits", maxQueryWork, queryVisits, queryLimited),
            diagnosticAnswer.assumptions.drop(4) + "CPG's context- and field-sensitive query must supply an extractable path with observed edges.", disagreement,
            modelsConsidered = diagnosticAnswer.modelsConsidered)
        val incomplete = answer.outcome == "unknown"
        return EvidenceChain(
            source = EvidenceChainBuilder.toLocationInfo(MatchedNode(sourceNode, customSpec(sourceNode))),
            sink = EvidenceChainBuilder.toLocationInfo(MatchedNode(sinkNode, customSpec(sinkNode))),
            reachable = false,
            sanitized = false,
            pathLength = 0,
            steps = emptyList(),
            reasoning = ReasoningInfo(
                queryTreeSummary = if (pathRejected) {
                    "The first CPG path returned through an inferred library body into an unrelated caller; no context-faithful evidence chain was found."
                } else if (queryResult.value) {
                    "CPG reported reachability, but its path could not be extracted; no evidence chain is available."
                } else if (diagnostics.witness.isNotEmpty()) {
                    "The raw DFG walk reached the target, but the context- and field-sensitive CPG query supplied no accepted witness."
                } else if (queryLimited) {
                    "The CPG query work limit was exhausted before an accepted witness was found."
                } else {
                    "No source-to-sink path was found in the current data-flow graph. This does not prove the flow is impossible."
                },
                assumptions = listOf("Sanitization was not evaluated for this trace query."),
                confidence = 0.0,
            ),
            status = if (incomplete) "incomplete" else "not_found",
            stoppedAt = answer.relevantGaps,
            truncated = diagnostics.truncated || queryLimited,
            sanitizationEvaluated = false,
            coverageStatus = if (incomplete) "incomplete_frontier" else "no_path_in_current_graph",
            assessment = answer,
            limitations = listOf("SANITIZATION_NOT_EVALUATED", "REFLECTION_AND_DYNAMIC_LOADING_NOT_PROVEN_COMPLETE") +
                if (pathRejected) listOf("INFERRED_CALL_CONTEXT_MISMATCH") else emptyList(),
        )
    }

    val dummySpec = customSpec(sourceNode, vulnClass)
    val dummySinkSpec = dummySpec.copy(kind = TaintKind.SINK, description = sinkNode.code ?: "sink")

    val rawFinding = RawFinding(
        source = MatchedNode(sourceNode, dummySpec),
        sink = MatchedNode(sinkNode, dummySinkSpec),
        queryTree = queryResult,
        sanitized = false,
        catalog = object : io.github.blindhacker99.codereason.catalog.SourceSinkCatalog {
            override val vulnClass = dummySpec.vulnClass
            override val language = dummySpec.language
            override val sources = listOf(dummySpec)
            override val sinks = listOf(dummySinkSpec)
            override val sanitizers = emptyList<TaintSpec>()
        },
        pathNodes = pathNodes,
    )

    val chain = chainBuilder.buildChain(rawFinding, catalogFinding = false)
    return chain.copy(
        sanitizationEvaluated = false,
        assessment = assessment("cpg_context_and_field_sensitive_dfg", listOf(sourceNode), sinkNode,
            pathNodes, chain.analysisGaps, emptyList(),
            listOf(QueryBudget("cpg_query_node_visits", maxQueryWork, queryVisits, queryLimited)),
            listOf("CPG's default context- and field-sensitive dataFlow query supplied this witness."),
            modelDependencies = chain.modelsUsed),
        limitations = chain.limitations + "SANITIZATION_NOT_EVALUATED",
        reasoning = ReasoningInfo(
            queryTreeSummary = "A data-flow path was found in the current graph. Sanitization was not evaluated for this trace query.",
            assumptions = listOf("Interprocedural analysis depends on the CPG's data-flow model."),
            confidence = ConfidenceScorer.score(rawFinding),
        ),
    )
}

private fun customSpec(node: Node, vulnClass: String = "custom") = TaintSpec(
    vulnClass = VulnClass.entries.find { it.name.equals(vulnClass, ignoreCase = true) } ?: VulnClass.SQLI,
    language = LanguageProfile.JAVA,
    fqn = "custom",
    kind = TaintKind.SOURCE,
    description = node.code ?: "source",
)

private fun extractFirstPath(queryTree: de.fraunhofer.aisec.cpg.query.QueryTree<Boolean>): List<Node>? {
    if (!queryTree.value) return null

    // CPG query paths interleave Node objects with edge objects (e.g.
    // ContextSensitiveDataflow). filterIsInstance<Node>() drops the edges so
    // callers see a clean List<Node>; an unchecked cast here would silently
    // accept an edge as a Node and crash later.
    for (child in queryTree.children) {
        if (child.value == true) {
            for (pathChild in child.children) {
                val pathValue = pathChild.value
                if (pathValue is List<*>) {
                    val nodes = pathValue.filterIsInstance<Node>()
                    if (nodes.isNotEmpty()) {
                        return nodes
                    }
                }
            }
        }
    }
    return null
}
