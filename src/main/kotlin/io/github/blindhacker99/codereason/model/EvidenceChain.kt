package io.github.blindhacker99.codereason.model

import kotlinx.serialization.Serializable
import io.github.blindhacker99.codereason.analysis.SemanticModelReference

@Serializable
data class EvidenceStep(
    val step: Int,
    val nodeId: String,
    val nodeType: String?,
    val code: String?,
    val file: String?,
    val line: Int?,
    val explanation: String,
    /** The observed CPG edge from this step to the next; null on the final step. */
    val edgeToNext: DfgEdgeEvidence? = null,
)

@Serializable
data class DfgEdgeEvidence(
    val observed: Boolean,
    val provenance: String,
    val edgeType: String?,
    val granularity: String?,
    val contextSensitive: Boolean,
    val functionSummary: Boolean,
    val inferredEndpoint: Boolean,
    val labels: List<String> = emptyList(),
    val models: List<SemanticModelReference> = emptyList(),
)

@Serializable
data class ReasoningInfo(
    val queryTreeSummary: String,
    val assumptions: List<String>,
    val confidence: Double,
)

@Serializable
data class AnalysisGap(
    val nodeId: String,
    val reason: String,
    val code: String?,
    val file: String?,
    val line: Int?,
    val relevance: String? = null,
)

@Serializable
data class EvidenceChain(
    val source: LocationInfo,
    val sink: LocationInfo,
    val reachable: Boolean,
    val sanitized: Boolean,
    val pathLength: Int,
    val steps: List<EvidenceStep>,
    val reasoning: ReasoningInfo,
    /** reachable, not_found, or incomplete. not_found means no path in the current graph. */
    val status: String = "reachable",
    val stoppedAt: List<AnalysisGap> = emptyList(),
    val truncated: Boolean = false,
    val sanitizationEvaluated: Boolean = true,
    /** Unresolved or inferred calls visible on the path; not a claim of complete coverage. */
    val analysisGaps: List<AnalysisGap> = emptyList(),
    val coverageStatus: String = "partial",
    val limitations: List<String> = emptyList(),
    val assessment: io.github.blindhacker99.codereason.analysis.QueryAssessment? = null,
    val modelsUsed: List<SemanticModelReference> = emptyList(),
)
