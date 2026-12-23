package io.github.blindhacker99.codereason.model

import de.fraunhofer.aisec.cpg.passes.Description
import io.github.blindhacker99.codereason.analysis.EntryPointOverride
import io.github.blindhacker99.codereason.analysis.DependencyContextOptions
import io.github.blindhacker99.codereason.analysis.DependencyContextReport
import io.github.blindhacker99.codereason.analysis.LibraryModelApplication
import io.github.blindhacker99.codereason.analysis.SemanticModelDefinition
import io.github.blindhacker99.codereason.analysis.JavaDispatchRefinementReport
import kotlinx.serialization.Serializable

@Serializable
data class AnalyzeProjectPayload(
    @Description("Absolute path to the project directory or source file to analyze.")
    val path: String,
    @Description("Languages to enable for analysis. Defaults to auto-detect. Options: java, python.")
    val languages: List<String>? = null,
    @Description("Optional source directories/files relative to path (or absolute within it). Prefer production roots.")
    val sourceRoots: List<String>? = null,
    @Description("Return source selection and root diagnostics without building or replacing the graph. Default false.")
    val preflightOnly: Boolean? = null,
    @Description("Include test, example, docs and generated directories below the selected roots. Default false. Explicitly selected roots/files are still included.")
    val includeNonProduction: Boolean? = null,
    @Description("Optional exact include/exclude rules for framework entrypoints. Applied to entrypoint and default call-path queries until the next analysis.")
    val entryPointOverrides: List<EntryPointOverride>? = null,
    @Description("Optional build-aware Java classpath/source roots and existing Python environment. No dependency installation or build command runs in the server.")
    val dependencyContext: DependencyContextOptions? = null,
)

@Serializable
data class ListChecksPayload(
    @Description("Filter by language: java, python. If omitted, shows all languages.")
    val language: String? = null,
    @Description("Filter by vulnerability class: sqli, xss, cmdi. If omitted, shows all.")
    val vulnClass: String? = null,
)

@Serializable
data class CheckInfo(
    val vulnClass: String,
    val cweId: Int,
    val cweName: String,
    val language: String,
    val sourcesCount: Int,
    val sinksCount: Int,
    val sanitizersCount: Int,
    val sources: List<String>,
    val sinks: List<String>,
    val sanitizers: List<String>,
)

@Serializable
data class AnalyzeProjectResult(
    val status: String,
    val filesAnalyzed: Int,
    val sourceSelection: io.github.blindhacker99.codereason.tools.SourceSelectionReport? = null,
    val totalNodes: Int,
    val functions: Int,
    val calls: Int,
    val translationUnits: Int = 0,
    val sourceFilesWithoutGraph: List<String> = emptyList(),
    val sourceFilesWithoutGraphTruncated: Boolean = false,
    val unresolvedCalls: Int = 0,
    val inferredOnlyCalls: Int = 0,
    val coverageStatus: String = "partial",
    val limitations: List<String> = emptyList(),
    val pythonListSummaryEdges: Int = 0,
    val pythonListSummaryCallsSkippedByBudget: Int = 0,
    val javaListSummaryEdges: Int = 0,
    val javaListSummaryUnsupportedOperations: Int = 0,
    val pythonConfigParserSummaryEdges: Int = 0,
    val pythonConfigParserSummaryUnsupportedOperations: Int = 0,
    val pythonForEachSummaryEdges: Int = 0,
    val pythonForEachSummaryLoopsSkippedByBudget: Int = 0,
    val javaMapSummaryEdges: Int = 0,
    val javaMapSummaryUnsupportedOperations: Int = 0,
    val javaBinaryTransformSummaryEdges: Int = 0,
    val javaConstantSwitchSummaryEdges: Int = 0,
    val javaConstantSwitchSummarySwitchesSkippedByBudget: Int = 0,
    val pythonLiteralMatchSummaryEdges: Int = 0,
    val pythonLiteralMatchSummarySwitchesSkippedByBudget: Int = 0,
    val pythonLocalListIndexSummaryEdges: Int = 0,
    val pythonLocalListIndexSummaryUnsupportedOperations: Int = 0,
    val javaServletParameterMapSummaryEdges: Int = 0,
    val javaServletParameterMapSummaryMapsSkippedByMutation: Int = 0,
    val javaProcessBuilderListSummaryEdges: Int = 0,
    val javaProcessBuilderListSummaryConstructorsSkipped: Int = 0,
    val javaStringBuilderSummaryEdges: Int = 0,
    val javaStringBuilderSummaryBuildersSkipped: Int = 0,
    val dependencyContext: DependencyContextReport? = null,
    val semanticModels: List<SemanticModelDefinition> = emptyList(),
    val libraryModels: List<LibraryModelApplication> = emptyList(),
    val javaDispatchRefinement: JavaDispatchRefinementReport? = null,
)
