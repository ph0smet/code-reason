package io.github.blindhacker99.codereason.tools

import io.github.blindhacker99.codereason.analysis.sourcePath

import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.functions
import de.fraunhofer.aisec.cpg.graph.nodes
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import io.github.blindhacker99.codereason.analysis.dependencyProjectRoot
import io.github.blindhacker99.codereason.analysis.semanticModelCatalog
import io.github.blindhacker99.codereason.analysis.EntryPointFinder
import io.github.blindhacker99.codereason.model.AnalyzeProjectPayload
import io.github.blindhacker99.codereason.model.AnalyzeProjectResult
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import java.io.File
import kotlinx.serialization.json.Json

fun Server.addAnalyzeProjectTool() {
    addTool<AnalyzeProjectPayload>(
        name = "reason_analyze_project",
        description =
            "Analyze a project directory or source file, building the Code Property Graph with all analysis passes for vulnerability detection.",
    ) { payload ->
        val file = File(payload.path)
        require(file.exists()) { "Path does not exist: ${payload.path}" }

        val topLevel = if (file.isDirectory) file else file.parentFile
        val dependencyRoot = dependencyProjectRoot(topLevel, payload.dependencyContext)
        val sourceFiles = collectAnalyzableFiles(file, payload.languages,
            payload.dependencyContext?.pythonEnvironment?.let { environment ->
                File(environment).let { if (it.isAbsolute) it else File(dependencyRoot, environment) }.canonicalFile
            }).map { it.absolutePath }

        require(sourceFiles.isNotEmpty()) { "No analyzable source files found at: ${payload.path}" }

        // Clean up previous analysis if any
        globalTranslationContext?.executedFrontends?.forEach { it.cleanup() }
        globalAnalysisResult = null
        globalTranslationContext = null
        globalEntryPointOverrides = emptyList()
        lastScanFindings = emptyList()

        val analysis = analyzeProjectSources(sourceFiles.map(::File), topLevel, payload.dependencyContext)
        val ctx = analysis.context
        val result = analysis.result

        val overrides = payload.entryPointOverrides.orEmpty()
        try {
            EntryPointFinder(result).findEntryPoints(overrides = overrides)
        } catch (e: Exception) {
            ctx.executedFrontends.forEach { it.cleanup() }
            throw e
        }

        globalAnalysisResult = result
        globalTranslationContext = ctx
        globalEntryPointOverrides = overrides

        val translationUnits = result.components.flatMap { it.translationUnits }
        val representedFiles = translationUnits.mapNotNull { it.location?.artifactLocation?.sourcePath }
            .map { File(it).canonicalPath }.toSet()
        val missingGraph = sourceFiles.filter { File(it).canonicalPath !in representedFiles }
        val unresolved = result.calls.count { it.invokes.isEmpty() }
        val inferredOnly = result.calls.count { it.invokes.isNotEmpty() && it.invokes.all { target -> target.isInferred } }

        val analysisResult =
            AnalyzeProjectResult(
                status = "ok",
                filesAnalyzed = sourceFiles.size,
                totalNodes = result.nodes.size,
                functions = result.functions.size,
                calls = result.calls.size,
                translationUnits = translationUnits.size,
                sourceFilesWithoutGraph = missingGraph.take(20),
                sourceFilesWithoutGraphTruncated = missingGraph.size > 20,
                unresolvedCalls = unresolved,
                inferredOnlyCalls = inferredOnly,
                coverageStatus = if (missingGraph.isNotEmpty() || unresolved > 0 || inferredOnly > 0)
                    "partial_graph" else "graph_built_with_known_limits",
                limitations = listOf("REFLECTION_AND_DYNAMIC_LOADING_NOT_PROVEN_COMPLETE", "LIBRARY_SUMMARIES_PARTIAL"),
                pythonListSummaryEdges = analysis.pythonListSummaryStats.edgesAdded,
                pythonListSummaryCallsSkippedByBudget = analysis.pythonListSummaryStats.callsSkippedByBudget,
                javaListSummaryEdges = analysis.javaListSummaryStats.edgesAdded,
                javaListSummaryUnsupportedOperations = analysis.javaListSummaryStats.unsupportedOperations,
                pythonConfigParserSummaryEdges = analysis.pythonConfigParserSummaryStats.edgesAdded,
                pythonConfigParserSummaryUnsupportedOperations = analysis.pythonConfigParserSummaryStats.unsupportedOperations,
                pythonForEachSummaryEdges = analysis.pythonForEachSummaryStats.edgesAdded,
                pythonForEachSummaryLoopsSkippedByBudget = analysis.pythonForEachSummaryStats.loopsSkippedByBudget,
                javaMapSummaryEdges = analysis.javaMapSummaryStats.edgesAdded,
                javaMapSummaryUnsupportedOperations = analysis.javaMapSummaryStats.unsupportedOperations,
                javaBinaryTransformSummaryEdges = analysis.javaBinaryTransformSummaryStats.edgesAdded,
                javaConstantSwitchSummaryEdges = analysis.javaConstantSwitchSummaryStats.edgesAdded,
                javaConstantSwitchSummarySwitchesSkippedByBudget = analysis.javaConstantSwitchSummaryStats.switchesSkippedByBudget,
                pythonLiteralMatchSummaryEdges = analysis.pythonLiteralMatchSummaryStats.edgesAdded,
                pythonLiteralMatchSummarySwitchesSkippedByBudget = analysis.pythonLiteralMatchSummaryStats.switchesSkippedByBudget,
                pythonLocalListIndexSummaryEdges = analysis.pythonLocalListIndexSummaryStats.edgesAdded,
                pythonLocalListIndexSummaryUnsupportedOperations = analysis.pythonLocalListIndexSummaryStats.unsupportedOperations,
                javaServletParameterMapSummaryEdges = analysis.javaServletParameterMapSummaryStats.edgesAdded,
                javaServletParameterMapSummaryMapsSkippedByMutation = analysis.javaServletParameterMapSummaryStats.mapsSkippedByMutation,
                javaProcessBuilderListSummaryEdges = analysis.javaProcessBuilderListSummaryStats.edgesAdded,
                javaProcessBuilderListSummaryConstructorsSkipped = analysis.javaProcessBuilderListSummaryStats.constructorsSkipped,
                javaStringBuilderSummaryEdges = analysis.javaStringBuilderSummaryStats.edgesAdded,
                javaStringBuilderSummaryBuildersSkipped = analysis.javaStringBuilderSummaryStats.buildersSkipped,
                dependencyContext = analysis.dependencyContext,
                semanticModels = semanticModelCatalog(),
                libraryModels = analysis.libraryModels,
                javaDispatchRefinement = analysis.javaDispatchRefinement,
            )

        CallToolResult(
            content = listOf(TextContent(Json.encodeToString(analysisResult)))
        )
    }
}

private fun isAnalyzableFile(file: File, languages: List<String>?): Boolean {
    val ext = file.extension.lowercase()
    val supportedByLanguage =
        mapOf(
            "java" to setOf("java"),
            "python" to setOf("py"),
        )

    return if (languages != null) {
        languages.any { lang ->
            supportedByLanguage[lang.lowercase()]?.contains(ext) == true
        }
    } else {
        supportedByLanguage.values.flatten().contains(ext)
    }
}

/** Keep project environments/generated output out of the application source selection. */
internal fun collectAnalyzableFiles(root: File, languages: List<String>?, environment: File? = null): List<File> {
    if (!root.isDirectory) return listOf(root).filter { isAnalyzableFile(it, languages) }
    val skipped = setOf(".git", ".gradle", "build", "target", "node_modules", ".venv", "venv", "__pycache__")
    return root.walkTopDown().onEnter { directory ->
        directory == root || (directory.name !in skipped && !File(directory, "pyvenv.cfg").isFile &&
            directory.canonicalFile != environment && !directory.name.endsWith(".dist-info") &&
            !(directory.name == "vendor" && directory.listFiles().orEmpty().any { it.name.endsWith(".dist-info") }))
    }.filter { it.isFile && isAnalyzableFile(it, languages) }.toList()
}
