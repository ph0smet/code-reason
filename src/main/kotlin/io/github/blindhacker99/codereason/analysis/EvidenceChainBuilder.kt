package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.edges.flows.ContextSensitiveDataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.declarations.Declaration
import de.fraunhofer.aisec.cpg.graph.declarations.Parameter
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.expressions.*
import io.github.blindhacker99.codereason.model.EvidenceChain
import io.github.blindhacker99.codereason.model.EvidenceStep
import io.github.blindhacker99.codereason.model.DfgEdgeEvidence
import io.github.blindhacker99.codereason.model.AnalysisGap
import io.github.blindhacker99.codereason.model.LocationInfo
import io.github.blindhacker99.codereason.model.ReasoningInfo

class EvidenceChainBuilder {

    fun buildChain(finding: RawFinding, catalogFinding: Boolean = true): EvidenceChain {
        val steps = finding.pathNodes.mapIndexed { index, node ->
            val next = finding.pathNodes.getOrNull(index + 1)
            EvidenceStep(
                step = index + 1,
                nodeId = node.id.toString(),
                nodeType = node::class.simpleName,
                code = node.code,
                file = node.location?.artifactLocation?.sourcePath,
                line = node.location?.region?.startLine,
                explanation = explainNode(node, index, finding, catalogFinding),
                edgeToNext = next?.let { dataflowEdgeEvidence(node, it) },
            )
        }

        val gaps = finding.pathNodes.filterIsInstance<Call>().mapNotNull { call ->
            val reason = when {
                call.invokes.isEmpty() -> "NO_TARGET"
                call.invokes.all { it.isInferred } -> "INFERRED_TARGET_ONLY"
                else -> null
            } ?: return@mapNotNull null
            AnalysisGap(call.id.toString(), reason, call.code?.take(160),
                call.location?.artifactLocation?.sourcePath, call.location?.region?.startLine)
        }.distinctBy { it.nodeId }
        val missingEdges = steps.count { it.edgeToNext?.observed == false }

        return EvidenceChain(
            source = toLocationInfo(finding.source),
            sink = toLocationInfo(finding.sink),
            reachable = true,
            sanitized = finding.sanitized,
            pathLength = finding.pathNodes.size,
            steps = steps,
            reasoning = buildReasoning(finding),
            modelsUsed = steps.flatMap { it.edgeToNext?.models.orEmpty() }.distinct(),
            analysisGaps = gaps,
            coverageStatus = if (gaps.isEmpty() && missingEdges == 0) "observed_path" else "partial_path",
            limitations = buildList {
                if (gaps.isNotEmpty()) add("UNRESOLVED_OR_INFERRED_CALLS_ON_PATH")
                if (missingEdges > 0) add("PATH_EDGE_NOT_IN_CURRENT_GRAPH")
                add("REFLECTION_AND_DYNAMIC_LOADING_NOT_PROVEN_COMPLETE")
            },
        )
    }

    private fun explainNode(node: Node, index: Int, finding: RawFinding, catalogFinding: Boolean): String {
        val isFirst = index == 0
        val isLast = index == finding.pathNodes.size - 1

        if (isFirst) {
            if (!catalogFinding) return "Selected start node for this data-flow trace"
            return "Taint source: ${finding.source.spec.description} — " +
                "user-controlled input enters here"
        }

        if (isLast) {
            if (!catalogFinding) return "Selected end node reached by the data-flow trace"
            return "Taint sink: ${finding.sink.spec.description} — " +
                "tainted value reaches dangerous operation"
        }

        if (!catalogFinding) return "Data-flow step through ${node::class.simpleName ?: "node"}"

        return when (node) {
            is Call -> "Function call '${node.name.localName}' — tainted data flows through call"
            is Variable -> "Variable '${node.name.localName}' — tainted value assigned"
            is Parameter -> "Parameter '${node.name.localName}' — tainted value passed as argument"
            is Reference -> "Reference to '${node.name.localName}' — tainted value read"
            is BinaryOperator -> "Binary operation '${node.operatorCode}' — tainted value used in expression"
            is Literal<*> -> "Literal value — data transformation"
            is Declaration -> "Declaration '${node.name.localName}' — tainted value stored"
            is Assign -> "Assignment — tainted value propagated"
            else -> "Node '${node::class.simpleName}' — tainted data propagates"
        }
    }

    private fun buildReasoning(finding: RawFinding): ReasoningInfo {
        val sourceName = finding.source.node.code ?: finding.source.spec.fqn
        val sinkName = finding.sink.node.code ?: finding.sink.spec.fqn

        val summary = if (finding.sanitized) {
            "The CPG shows a path from '$sourceName' to '$sinkName' through a configured sanitizer"
        } else {
            "The CPG shows a path from '$sourceName' to '$sinkName'; no configured sanitizer was observed on it"
        }

        return ReasoningInfo(
            queryTreeSummary = summary,
            assumptions = buildAssumptionList(finding),
            confidence = ConfidenceScorer.score(finding),
        )
    }

    private fun buildAssumptionList(finding: RawFinding): List<String> {
        val assumptions = mutableListOf<String>()
        assumptions.add("This path depends on the current CPG data-flow model and configured catalog")

        if (finding.pathNodes.size > 10) {
            assumptions.add("Long taint path (${finding.pathNodes.size} nodes) — may include false positive propagation")
        }

        return assumptions
    }

    companion object {
        fun toLocationInfo(matched: MatchedNode): LocationInfo {
            return LocationInfo(
                nodeId = matched.node.id.toString(),
                code = matched.node.code,
                file = matched.node.location?.artifactLocation?.sourcePath,
                line = matched.node.location?.region?.startLine,
                column = matched.node.location?.region?.startColumn,
                description = matched.spec.description,
            )
        }
    }
}

/** Edge provenance shared by traces and endpoint reachability witnesses. */
fun dataflowEdgeEvidence(from: Node, to: Node, selectedEdge: Dataflow? = null): DfgEdgeEvidence {
    require(selectedEdge == null || (selectedEdge.start === from && selectedEdge.end === to))
    val edge = selectedEdge ?: from.nextDFGEdges.firstOrNull { it.end == to }
    return DfgEdgeEvidence(
        observed = edge != null,
        provenance = when {
            edge == null -> "missing_in_current_graph"
            edge.labels.any { it.startsWith("code-reason:") } -> "code_reason_summary"
            edge.functionSummary -> "cpg_function_summary"
            else -> "cpg_dataflow"
        },
        edgeType = edge?.let { it::class.simpleName },
        granularity = edge?.granularity?.let { it::class.simpleName },
        contextSensitive = edge is ContextSensitiveDataflow,
        functionSummary = edge?.functionSummary == true,
        inferredEndpoint = from.isInferred || to.isInferred,
        labels = edge?.labels?.sorted().orEmpty(),
        models = edge?.let(::modelsForEdge).orEmpty(),
    )
}
