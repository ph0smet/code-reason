package io.github.blindhacker99.codereason.model

import kotlinx.serialization.Serializable
import io.github.blindhacker99.codereason.analysis.SemanticModelReference

@Serializable
data class LocationInfo(
    val nodeId: String,
    val code: String? = null,
    val file: String? = null,
    val line: Int? = null,
    val column: Int? = null,
    val description: String,
)

@Serializable
data class Finding(
    val id: String,
    val vulnClass: String,
    val cweId: Int,
    val cweName: String,
    val severity: String,
    val confidence: Double,
    val source: LocationInfo,
    val sink: LocationInfo,
    val sanitizerPresent: Boolean,
    val summary: String,
    val evidenceChainPreview: String,
    val modelsUsed: List<SemanticModelReference> = emptyList(),
)

@Serializable
data class ScanSummary(
    val totalFindings: Int,
    val bySeverity: Map<String, Int>,
    val byVulnClass: Map<String, Int>,
    val returnedFindings: Int = totalFindings,
    val status: String = "observed_findings",
    val infeasibleConstantBranchPathsSuppressed: Int = 0,
    val inferredCallContextPathsSuppressed: Int = 0,
    val clearedStringBuilderPathsSuppressed: Int = 0,
    val distinctMapKeyPathsSuppressed: Int = 0,
    val localAlternativeQueriesAttempted: Int = 0,
    val localAlternativePathsRecovered: Int = 0,
    val localAlternativeQueriesSkippedByBudget: Int = 0,
)

@Serializable
data class CatalogMatchLocation(
    val spec: String,
    val nodeId: String,
    val file: String?,
    val line: Int?,
    val code: String?,
)

@Serializable
data class CatalogCoverage(
    val language: String,
    val vulnClass: String,
    val sourceCandidates: Int,
    val sinkCandidates: Int,
    val matchedSourcesBySpec: Map<String, Int>,
    val matchedSinksBySpec: Map<String, Int>,
    val sourceExamples: List<CatalogMatchLocation>,
    val sinkExamples: List<CatalogMatchLocation>,
    val sourceExamplesTruncated: Boolean,
    val sinkExamplesTruncated: Boolean,
    val unresolvedCalls: Int,
    val inferredOnlyCalls: Int,
    val callGapExamples: List<AnalysisGap>,
    val callGapExamplesTruncated: Boolean,
    val status: String,
    val limitations: List<String>,
)

@Serializable
data class ScanResult(
    val summary: ScanSummary,
    val findings: List<Finding>,
    val coverage: List<CatalogCoverage> = emptyList(),
    val nextCursor: String? = null,
)
