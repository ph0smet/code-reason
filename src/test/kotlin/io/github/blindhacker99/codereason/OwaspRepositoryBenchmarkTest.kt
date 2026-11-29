package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.nodes
import de.fraunhofer.aisec.cpg.TranslationManager
import io.github.blindhacker99.codereason.analysis.EntryPointFinder
import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.TaintAnalyzer
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import io.github.blindhacker99.codereason.catalog.CatalogRegistry
import io.github.blindhacker99.codereason.catalog.LanguageProfile
import io.github.blindhacker99.codereason.catalog.VulnClass
import java.io.File
import java.lang.management.ManagementFactory
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals

private const val JAVA_REVISION = "10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17"
private const val PYTHON_REVISION = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
private val supportedCategories = listOf("sqli", "cmdi", "xss")

@Serializable
private data class OwaspCase(
    val id: String,
    val category: String,
    val expectedVulnerable: Boolean,
    val verdict: String,
    val unsanitizedFindings: Int,
    val pathsWithConcreteDfgEdges: Int,
    val pathsWithSourceAndSinkLocations: Int,
    val pathsWithSourceInAnotherCase: Int,
    val httpEntrypointDetected: Boolean,
    val evidenceBytes: Int,
    val pathExamples: List<List<String>>,
)

@Serializable
private data class OwaspRepositoryResult(
    val language: String,
    val revision: String,
    val selectedCaseFiles: Int,
    val analyzedSourceFiles: Int,
    val nodes: Int,
    val calls: Int,
    val callsWithConcreteTarget: Int,
    val callsWithInferredTargetOnly: Int,
    val callsWithNoTarget: Int,
    val httpEntrypointsInCases: Int,
    val analysisMs: Double,
    val scanMsByCategory: Map<String, Double>,
    val heapAfterAnalysisBytes: Long,
    val cases: List<OwaspCase>,
)

@Serializable
private data class OwaspReport(
    val schemaVersion: Int,
    val samplePerLabelAndCategory: Int,
    val selection: String,
    val javaVersion: String,
    val cpgCoreSha256: String,
    val repositories: List<OwaspRepositoryResult>,
    val truePositive: Int,
    val falseNegative: Int,
    val falsePositive: Int,
    val trueNegative: Int,
    val reportBytes: Int,
)

private data class Label(val id: String, val category: String, val vulnerable: Boolean)

/** Opt-in, revision-pinned real repository benchmark. Detection misses remain measurements, not test failures. */
class OwaspRepositoryBenchmarkTest {
    private val json = Json { prettyPrint = true }

    @Test
    fun benchmarkPinnedRepositories() {
        val root = File(System.getProperty("owaspBenchmark.root", "build/owasp-benchmarks")).canonicalFile
        val perLabel = System.getProperty("owaspBenchmark.perLabel", "5").toInt()
        require(perLabel in 1..20) { "owaspBenchmark.perLabel must be 1..20" }

        val repositories = listOf(
            runRepository(File(root, "java"), "java", JAVA_REVISION, "expectedresults-1.2.csv", perLabel),
            runRepository(File(root, "python"), "python", PYTHON_REVISION, "expectedresults-0.1.csv", perLabel),
        )
        val verdicts = repositories.flatMap { it.cases }.groupingBy { it.verdict }.eachCount()
        val report = OwaspReport(
            schemaVersion = 1,
            samplePerLabelAndCategory = perLabel,
            selection = "SHA-256(language:category:label:case-id), lowest hashes first",
            javaVersion = System.getProperty("java.version"),
            cpgCoreSha256 = sha256(File(TranslationManager::class.java.protectionDomain.codeSource.location.toURI())),
            repositories = repositories,
            truePositive = verdicts["tp"] ?: 0,
            falseNegative = verdicts["fn"] ?: 0,
            falsePositive = verdicts["fp"] ?: 0,
            trueNegative = verdicts["tn"] ?: 0,
            reportBytes = 0,
        )
        var reportWithSize = report
        repeat(3) {
            reportWithSize = reportWithSize.copy(
                reportBytes = json.encodeToString(reportWithSize).toByteArray(StandardCharsets.UTF_8).size + 1,
            )
        }
        val output = File(System.getProperty("owaspBenchmark.output", "build/reports/owasp-benchmark/results.json"))
        output.parentFile.mkdirs()
        output.writeText(json.encodeToString(reportWithSize) + "\n")
        File(output.parentFile, "results.md").writeText(markdown(reportWithSize))
        println("OWASP: TP=${report.truePositive}, FN=${report.falseNegative}, FP=${report.falsePositive}, TN=${report.trueNegative}")
        println("Results: ${output.absolutePath}")
    }

    private fun runRepository(
        root: File,
        language: String,
        expectedRevision: String,
        labelFile: String,
        perLabel: Int,
    ): OwaspRepositoryResult {
        require(root.isDirectory) { "Missing $root; run scripts/fetch-owasp-benchmarks.sh first" }
        val actualRevision = ProcessBuilder("git", "-C", root.path, "rev-parse", "HEAD")
            .redirectErrorStream(true).start().let { process ->
                val output = process.inputStream.bufferedReader().readText().trim()
                require(process.waitFor() == 0) { "Cannot verify revision of $root: $output" }
                output
            }
        assertEquals(expectedRevision, actualRevision, "Benchmark repository revision changed: $root")

        val labels = File(root, labelFile).readLines().filter { it.isNotBlank() && !it.startsWith('#') }
            .map { line ->
                val fields = line.split(',')
                require(fields.size == 4) { "Invalid OWASP label: $line" }
                Label(fields[0], fields[1], fields[2].toBooleanStrict())
            }
        val selected = supportedCategories.flatMap { category ->
            listOf(true, false).flatMap { vulnerable ->
                labels.filter { it.category == category && it.vulnerable == vulnerable }
                    .sortedBy { stableSampleKey(language, it) }.take(perLabel).also {
                        require(it.size == perLabel) { "Too few $language $category $vulnerable cases" }
                    }
            }
        }.sortedBy { it.id }
        val caseFiles = selected.associateWith { label ->
            val path = if (language == "java")
                "src/main/java/org/owasp/benchmark/testcode/${label.id}.java"
            else "testcode/${label.id}.py"
            File(root, path).also { require(it.isFile) { "Missing pinned case file $it" } }
        }
        val extraFiles = if (language == "java")
            File(root, "src/main/java/org/owasp/benchmark/helpers").walkTopDown()
                .filter { it.isFile && it.extension == "java" }.toList()
        else File(root, "helpers").walkTopDown().filter { it.isFile && it.extension == "py" }.toList() +
            File(root, "app.py")
        val sources = (caseFiles.values + extraFiles).distinct().sortedBy { it.path }
        val context = run {
            val started = System.nanoTime()
            val analysis = analyzeProjectSources(sources, root)
            analysis to elapsedMs(started)
        }
        try {
            val (analysis, analysisMs) = context
            val result = analysis.result
            val heapAfterAnalysis = ManagementFactory.getMemoryMXBean().heapMemoryUsage.used
            val calls = result.calls.filter { call ->
                caseFiles.values.any { it.name == File(call.location?.artifactLocation?.fileName.orEmpty()).name }
            }
            val entryFiles = EntryPointFinder(result).findEntryPoints("http")
                .mapNotNull { it.file?.let(::File)?.name }.toSet()
            val profile = if (language == "java") LanguageProfile.JAVA else LanguageProfile.PYTHON
            val scanMs = linkedMapOf<String, Double>()
            val findingsByCategory = supportedCategories.associateWith { category ->
                val catalog = CatalogRegistry.getCatalogs(
                    VulnClass.entries.single { it.name.equals(category, ignoreCase = true) }, profile,
                ).single()
                val started = System.nanoTime()
                TaintAnalyzer(result).analyzeCatalog(catalog).also { scanMs[category] = elapsedMs(started) }
            }
            val cases = selected.map { label ->
                val fileName = caseFiles.getValue(label).name
                val findings = findingsByCategory.getValue(label.category).filter { finding ->
                    !finding.sanitized && File(finding.sink.node.location?.artifactLocation?.fileName.orEmpty()).name == fileName
                }
                val verdict = when {
                    findings.isNotEmpty() && label.vulnerable -> "tp"
                    findings.isNotEmpty() -> "fp"
                    label.vulnerable -> "fn"
                    else -> "tn"
                }
                OwaspCase(
                    id = label.id,
                    category = label.category,
                    expectedVulnerable = label.vulnerable,
                    verdict = verdict,
                    unsanitizedFindings = findings.size,
                    pathsWithConcreteDfgEdges = findings.count { finding ->
                        finding.pathNodes.size >= 2 && finding.pathNodes.zipWithNext().all { (a, b) -> b in a.nextDFG }
                    },
                    pathsWithSourceAndSinkLocations = findings.count { finding ->
                        finding.source.node.location != null && finding.sink.node.location != null
                    },
                    pathsWithSourceInAnotherCase = findings.count { finding ->
                        val sourceFile = File(finding.source.node.location?.artifactLocation?.fileName.orEmpty()).name
                        sourceFile.startsWith("BenchmarkTest") && sourceFile != fileName
                    },
                    httpEntrypointDetected = fileName in entryFiles,
                    evidenceBytes = findings.take(3).sumOf { finding ->
                        json.encodeToString(EvidenceChainBuilder().buildChain(finding))
                            .toByteArray(StandardCharsets.UTF_8).size
                    },
                    pathExamples = findings.take(3).map { finding ->
                        finding.pathNodes.take(30).map { node ->
                            "${File(node.location?.artifactLocation?.fileName.orEmpty()).name}:" +
                                "${node.location?.region?.startLine ?: 0}:${node.code?.take(100).orEmpty()}"
                        }
                    },
                )
            }
            return OwaspRepositoryResult(
                language = language,
                revision = expectedRevision,
                selectedCaseFiles = selected.size,
                analyzedSourceFiles = sources.size,
                nodes = result.nodes.size,
                calls = calls.size,
                callsWithConcreteTarget = calls.count { it.invokes.any { target -> !target.isInferred } },
                callsWithInferredTargetOnly = calls.count { it.invokes.isNotEmpty() && it.invokes.all { target -> target.isInferred } },
                callsWithNoTarget = calls.count { it.invokes.isEmpty() },
                httpEntrypointsInCases = cases.count { it.httpEntrypointDetected },
                analysisMs = analysisMs,
                scanMsByCategory = scanMs,
                heapAfterAnalysisBytes = heapAfterAnalysis,
                cases = cases,
            )
        } finally {
            context.first.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    private fun stableSampleKey(language: String, label: Label): String =
        MessageDigest.getInstance("SHA-256")
            .digest("$language:${label.category}:${label.vulnerable}:${label.id}".toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun elapsedMs(started: Long) = (System.nanoTime() - started) / 1_000_000.0

    private fun markdown(report: OwaspReport): String = buildString {
        appendLine("# OWASP repository benchmark")
        appendLine()
        appendLine("Pinned Java and Python OWASP Benchmark sources. ${report.samplePerLabelAndCategory} cases per vulnerability label and class, selected by ${report.selection}. These are repo-derived case files plus their shared helpers; the full suites are not analyzed. CPG core SHA-256: `${report.cpgCoreSha256}`.")
        appendLine()
        appendLine("| Language | Revision | Cases | Files | TP | FN | FP | TN | HTTP entries | Concrete / inferred / unresolved calls | CPG ms | Scan ms | Heap after analysis MiB | Evidence KiB |")
        appendLine("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |")
        report.repositories.forEach { repo ->
            val counts = repo.cases.groupingBy { it.verdict }.eachCount()
            appendLine("| ${repo.language} | `${repo.revision.take(12)}` | ${repo.selectedCaseFiles} | ${repo.analyzedSourceFiles} | ${counts["tp"] ?: 0} | ${counts["fn"] ?: 0} | ${counts["fp"] ?: 0} | ${counts["tn"] ?: 0} | ${repo.httpEntrypointsInCases}/${repo.selectedCaseFiles} | ${repo.callsWithConcreteTarget}/${repo.callsWithInferredTargetOnly}/${repo.callsWithNoTarget} | ${"%.1f".format(repo.analysisMs)} | ${"%.1f".format(repo.scanMsByCategory.values.sum())} | ${"%.1f".format(repo.heapAfterAnalysisBytes / 1048576.0)} | ${"%.1f".format(repo.cases.sumOf { it.evidenceBytes } / 1024.0)} |")
        }
        appendLine()
        appendLine("TP=${report.truePositive}, FN=${report.falseNegative}, FP=${report.falsePositive}, TN=${report.trueNegative}. JSON report size: ${report.reportBytes} bytes. Verdicts use OWASP category labels and unsanitized findings with a sink in the case file. Evidence bytes include up to three serialized paths per case. Concrete DFG-edge, source/sink location, and cross-case source counts are in JSON. Times are single runs in one JVM; heap is an after-analysis observation, not peak RSS. Misses can reflect unsupported framework semantics, incomplete dependencies, or graph limitations. This sampled result is not a full OWASP scorecard.")
    }
}
