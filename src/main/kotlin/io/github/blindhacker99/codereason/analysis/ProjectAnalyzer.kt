package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.InferenceConfiguration
import de.fraunhofer.aisec.cpg.TranslationConfiguration
import de.fraunhofer.aisec.cpg.TranslationContext
import de.fraunhofer.aisec.cpg.TranslationManager
import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.frontends.java.JavaFrontendConfiguration
import de.fraunhofer.aisec.cpg.frontends.java.JavaLanguageFrontend
import de.fraunhofer.aisec.cpg.passes.ControlDependenceGraphPass
import de.fraunhofer.aisec.cpg.passes.ProgramDependenceGraphPass
import java.io.File

data class ProjectAnalysis(
    val context: TranslationContext,
    val result: TranslationResult,
    val pythonListSummaryStats: PythonListSummaryStats,
    val javaListSummaryStats: JavaListSummaryStats,
    val pythonConfigParserSummaryStats: PythonConfigParserSummaryStats,
    val pythonForEachSummaryStats: PythonForEachSummaryStats,
    val javaMapSummaryStats: JavaMapSummaryStats,
    val javaBinaryTransformSummaryStats: JavaBinaryTransformSummaryStats,
    val javaConstantSwitchSummaryStats: JavaConstantSwitchSummaryStats,
    val pythonLiteralMatchSummaryStats: PythonLiteralMatchSummaryStats,
    val pythonLocalListIndexSummaryStats: PythonLocalListIndexSummaryStats,
    val javaServletParameterMapSummaryStats: JavaServletParameterMapSummaryStats,
    val javaProcessBuilderListSummaryStats: JavaProcessBuilderListSummaryStats,
    val javaStringBuilderSummaryStats: JavaStringBuilderSummaryStats,
    val dependencyContext: DependencyContextReport,
    val libraryModels: List<LibraryModelApplication>,
    val javaDispatchRefinement: JavaDispatchRefinementReport,
)

/** Shared production analysis configuration, also used by the labeled benchmark. */
fun analyzeProjectSources(sourceFiles: List<File>, topLevel: File, dependencyOptions: DependencyContextOptions? = null): ProjectAnalysis {
    require(sourceFiles.isNotEmpty()) { "No source files to analyze" }
    val dependencies = resolveDependencyContext(topLevel, dependencyOptions)
    require(dependencyOptions == null || sourceFiles.all { it.canonicalFile.toPath().startsWith(File(dependencies.report.projectRoot).toPath()) }) {
        "Dependency project root must contain the selected application source files"
    }
    val builder =
        TranslationConfiguration.builder()
            .optionalLanguage("de.fraunhofer.aisec.cpg.frontends.java.JavaLanguage")
            .optionalLanguage("de.fraunhofer.aisec.cpg.frontends.python.PythonLanguage")
            .topLevel(if (dependencyOptions != null) File(dependencies.report.projectRoot) else topLevel)
            .sourceLocations(sourceFiles)
            .useParallelFrontends(false)
            .defaultPasses()
            .registerPass<ControlDependenceGraphPass>()
            .registerPass<ProgramDependenceGraphPass>()
            .inferenceConfiguration(
                InferenceConfiguration.builder().inferRecords(true).build()
            )
            .debugParser(true)
    if (dependencies.javaClasspath.isNotEmpty() || dependencies.javaSourceRoots.isNotEmpty()) {
        builder.configureFrontend<JavaLanguageFrontend>(JavaFrontendConfiguration(
            sourceRoots = dependencies.javaSourceRoots.map(File::toPath),
            classpath = dependencies.javaClasspath.map(File::toPath)))
    }
    dependencies.pythonIncludePaths.forEach { builder.includePath(it.toPath()) }
    builder.loadIncludes(dependencies.pythonIncludePaths.isNotEmpty())
    val config = builder.build()

    val context = TranslationContext(config)
    val result = TranslationManager.builder().config(config).build().analyze(context).get()
    val dispatchRefinement = refineConcreteJavaDispatch(result)
    val summaryStats = addPythonListAppendSummaries(result)
    val javaSummaryStats = addJavaLocalListSummaries(result)
    val configSummaryStats = addPythonConfigParserSummaries(result)
    val forEachSummaryStats = addPythonForEachSummaries(result)
    val mapSummaryStats = addJavaLocalMapSummaries(result)
    val binaryTransformSummaryStats = addJavaBinaryTransformSummaries(result)
    val branchFilter = ConstantBranchFilter(result)
    val switchSummaryStats = branchFilter.addFeasibleSwitchSummaries()
    val matchSummaryStats = branchFilter.addFeasiblePythonMatchSummaries()
    val pythonListIndexStats = addPythonLocalListIndexSummaries(result)
    val servletMapStats = addJavaServletParameterMapSummaries(result)
    val processBuilderListStats = addJavaProcessBuilderListSummaries(result)
    val stringBuilderStats = addJavaStringBuilderSummaries(result)
    val werkzeugModel = addWerkzeugPasswordHashSummary(result, dependencies.report)
    return ProjectAnalysis(context, result, summaryStats, javaSummaryStats, configSummaryStats,
        forEachSummaryStats, mapSummaryStats, binaryTransformSummaryStats, switchSummaryStats,
        matchSummaryStats,
        pythonListIndexStats, servletMapStats, processBuilderListStats, stringBuilderStats, dependencies.report, listOf(werkzeugModel), dispatchRefinement)
}
