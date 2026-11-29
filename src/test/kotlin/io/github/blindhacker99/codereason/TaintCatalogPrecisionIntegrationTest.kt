package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.declarations.Parameter
import io.github.blindhacker99.codereason.analysis.TaintAnalyzer
import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import io.github.blindhacker99.codereason.analysis.traverseDataflow
import io.github.blindhacker99.codereason.tools.traceAndBuildChain
import io.github.blindhacker99.codereason.catalog.java.JavaCmdiCatalog
import io.github.blindhacker99.codereason.catalog.java.JavaSqliCatalog
import io.github.blindhacker99.codereason.catalog.java.JavaXssCatalog
import io.github.blindhacker99.codereason.catalog.python.PythonCmdiCatalog
import io.github.blindhacker99.codereason.catalog.python.PythonSqliCatalog
import io.github.blindhacker99.codereason.catalog.python.PythonXssCatalog
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TaintCatalogPrecisionIntegrationTest {
    private fun <T> analyzeCase(path: String, language: String, test: (de.fraunhofer.aisec.cpg.TranslationResult) -> T): T {
        val dir = File("src/test/resources/benchmark/cases/$path").canonicalFile
        val extension = if (language == "java") "java" else "py"
        val files = dir.walkTopDown().filter { it.isFile && it.extension == extension }
            .sortedBy { it.name }.toList()
        val analysis = analyzeProjectSources(files, dir)
        return try { test(analysis.result) }
        finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `agent DFG walk rejects unrelated inferred call return but keeps local flow`() {
        val dir = File("src/test/resources/fixtures/java/catalog").canonicalFile
        val files = listOf("InferredCallContextEarlier.java", "InferredCallContextLater.java")
            .map { File(dir, it) }
        val analysis = analyzeProjectSources(files, dir)
        try {
            val calls = analysis.result.calls
            fun call(file: String, name: String) = calls.single { node ->
                node.location?.artifactLocation?.fileName?.endsWith(file) == true &&
                    node.name.localName == name
            }
            val source = call("InferredCallContextEarlier.java", "getQueryString")
            val local = call("InferredCallContextEarlier.java", "decode")
            val unrelated = call("InferredCallContextLater.java", "decode")
            val raw = traverseDataflow(source, "forward", 5_000)
            val contextual = traverseDataflow(source, "forward", 5_000, analysis.result)
            assertTrue(local in contextual.reachable)
            assertTrue(unrelated in raw.reachable)
            assertFalse(unrelated in contextual.reachable)
            assertTrue(contextual.inferredContextTransitionsSuppressed > 0)
            assertTrue(contextual.stoppedAt.any { it.reason == "INFERRED_CALL_CONTEXT_MISMATCH" })
            val localTrace = traceAndBuildChain(source, local, "custom", EvidenceChainBuilder(), analysis.result)
            assertTrue(localTrace.reachable)
            val unrelatedTrace = traceAndBuildChain(source, unrelated, "custom", EvidenceChainBuilder(), analysis.result)
            assertFalse(unrelatedTrace.reachable)
            assertEquals("incomplete", unrelatedTrace.status)
            assertTrue("INFERRED_CALL_CONTEXT_MISMATCH" in unrelatedTrace.limitations)
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Spring request parameter reaches command argument across files`() {
        analyzeCase("java_cross_file_cmdi", "java") { result ->
            val findings = TaintAnalyzer(result).analyzeCatalog(JavaCmdiCatalog)
            assertEquals(1, findings.size)
            val finding = findings.single()
            assertTrue(finding.source.node is Parameter)
            assertEquals("format", finding.source.node.name.localName)
            assertEquals(20, finding.source.node.location?.region?.startLine)
            val exec = result.calls.single { it.name.localName == "exec" && it.location?.region?.startLine == 16 }
            assertEquals(exec.arguments[0], finding.sink.node)
            assertFalse(finding.sanitized)
            val evidence = EvidenceChainBuilder().buildChain(finding)
            assertTrue(evidence.steps.dropLast(1).all { it.edgeToNext?.observed == true })
            assertTrue(evidence.steps.last().edgeToNext == null)
            assertTrue(evidence.limitations.contains("REFLECTION_AND_DYNAMIC_LOADING_NOT_PROVEN_COMPLETE"))
        }
    }

    @Test
    fun `servlet SQL flow has one source and one sink argument`() {
        analyzeCase("java_direct_sqli", "java") { result ->
            val findings = TaintAnalyzer(result).analyzeCatalog(JavaSqliCatalog)
            assertEquals(1, findings.size)
            val finding = findings.single()
            assertEquals(20, finding.source.node.location?.region?.startLine)
            val call = result.calls.single { it.name.localName == "executeQuery" && it.location?.region?.startLine == 26 }
            assertEquals(call.arguments[0], finding.sink.node)
            val coverage = TaintAnalyzer(result).coverage(JavaSqliCatalog)
            assertTrue(coverage.sourceCandidates > 0)
            assertTrue(coverage.sinkCandidates > 0)
        }
    }

    @Test
    fun `Python bound values do not taint SQL text`() {
        analyzeCase("python_parameterized_sqli", "python") { result ->
            assertTrue(TaintAnalyzer(result).analyzeCatalog(PythonSqliCatalog).isEmpty())
        }
        analyzeCase("python_direct_sqli", "python") { result ->
            val findings = TaintAnalyzer(result).analyzeCatalog(PythonSqliCatalog)
            assertEquals(1, findings.size)
            val call = result.calls.single { it.name.localName == "execute" && it.location?.region?.startLine == 11 }
            assertEquals(call.arguments[0], findings.single().sink.node)
        }
    }

    @Test
    fun `request headers and raw Flask responses are modeled without generic get false sources`() {
        val file = File("src/test/resources/fixtures/python/catalog_precision.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val cmdi = TaintAnalyzer(analysis.result).analyzeCatalog(PythonCmdiCatalog)
            assertEquals(listOf(10), cmdi.mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            val xss = TaintAnalyzer(analysis.result).analyzeCatalog(PythonXssCatalog)
            assertTrue(xss.any { it.sink.node.location?.region?.startLine == 11 })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Flask form subscripts taint SQL text but not bound values`() {
        val file = File("src/test/resources/fixtures/python/flask_form_subscript_sql.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val analyzer = TaintAnalyzer(analysis.result)
            val coverage = analyzer.coverage(PythonSqliCatalog)
            assertEquals(2, coverage.matchedSourcesBySpec["flask.request.form.__getitem__"])
            val findings = analyzer.analyzeCatalog(PythonSqliCatalog).filterNot { it.sanitized }
            assertEquals(listOf(10), findings.mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            assertTrue(findings.all { it.source.node.location?.region?.startLine == 9 })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `JDBC batch SQL and servlet parameter-map reflection are modeled`() {
        val file = File("src/test/resources/fixtures/java/catalog/ServletBatchCases.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val sqli = TaintAnalyzer(analysis.result).analyzeCatalog(JavaSqliCatalog)
            assertTrue(sqli.any { it.sink.node.location?.region?.startLine == 11 })
            val xss = TaintAnalyzer(analysis.result).analyzeCatalog(JavaXssCatalog)
            assertTrue(xss.any { it.sink.node.location?.region?.startLine == 13 })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Python list append reaches later argument with explicit summary provenance but clear stops it`() {
        val file = File("src/test/resources/fixtures/python/list_append_summary.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.pythonListSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(PythonCmdiCatalog)
            assertEquals(listOf(14), findings.mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            val chain = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(chain.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:python-list-append" in it.edgeToNext.labels })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Java local list index follows add and remove order`() {
        val file = File("src/test/resources/fixtures/java/catalog/ListIndexSummary.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.javaListSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(JavaSqliCatalog)
            val sinkLines = findings.mapNotNull { it.sink.node.location?.region?.startLine }.distinct()
            assertEquals(listOf(16), sinkLines)
            val chain = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(chain.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:java-local-list-index" in it.edgeToNext.labels })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `raw Flask response models the body but excludes header-only paths`() {
        val file = File("src/test/resources/fixtures/python/flask_response_parts.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(PythonXssCatalog)
            assertEquals(listOf(9), findings.mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `ConfigParser summary preserves literal section and key identity`() {
        val file = File("src/test/resources/fixtures/python/configparser_summary.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.pythonConfigParserSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(PythonSqliCatalog)
            assertEquals(listOf(16), findings.mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            val chain = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(chain.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:python-configparser-key" in it.edgeToNext.labels })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `servlet header enumeration reaches printf while ESAPI HTML encoding is recognized`() {
        val file = File("src/test/resources/fixtures/java/catalog/ServletCatalogVariants.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(JavaXssCatalog)
            assertEquals(listOf(11), findings.filterNot { it.sanitized }
                .mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            assertTrue(findings.any { it.sanitized && it.sink.node.location?.region?.startLine == 18 })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Runtime exec environment argument is modeled separately from command argument`() {
        val file = File("src/test/resources/fixtures/java/catalog/ServletCatalogVariants.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(JavaCmdiCatalog)
            assertEquals(listOf(24), findings.filterNot { it.sanitized }
                .mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            assertTrue(findings.all { it.sink.spec.paramIndex == 1 })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `constant branch filter removes infeasible arms but keeps unknown conditions`() {
        val file = File("src/test/resources/fixtures/java/catalog/ConstantBranchCases.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val analyzer = TaintAnalyzer(analysis.result)
            val findings = analyzer.analyzeCatalog(JavaCmdiCatalog)
            assertEquals(listOf(26, 33, 41), findings.filterNot { it.sanitized }
                .mapNotNull { it.sink.node.location?.region?.startLine }.distinct().sorted())
            assertTrue(analyzer.infeasibleConstantBranchPathsSuppressed >= 2)
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Python foreach summary carries an element into the body but stops after overwrite`() {
        val file = File("src/test/resources/fixtures/python/foreach_summary.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.pythonForEachSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(PythonCmdiCatalog)
            assertEquals(listOf(10), findings.filterNot { it.sanitized }
                .mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            val chain = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(chain.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:python-foreach-element" in it.edgeToNext.labels })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Java local map summary preserves literal keys`() {
        val file = File("src/test/resources/fixtures/java/catalog/MapKeySummary.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.javaMapSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(JavaSqliCatalog)
            assertEquals(listOf(15), findings.filterNot { it.sanitized }
                .mapNotNull { it.sink.node.location?.region?.startLine }.distinct())
            val chain = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(chain.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:java-local-map-key" in it.edgeToNext.labels })
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `Java conversion and exact sink matching close measured gaps`() {
        val file = File("src/test/resources/fixtures/java/catalog/JavaMeasuredGapCases.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.javaBinaryTransformSummaryStats.edgesAdded > 0)
            val cmdi = TaintAnalyzer(analysis.result).analyzeCatalog(JavaCmdiCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(13, 19), cmdi.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct().sorted())
            val conversion = cmdi.single { it.sink.node.location?.region?.startLine == 13 }
            val evidence = EvidenceChainBuilder().buildChain(conversion)
            assertTrue(evidence.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:java-content-conversion" in it.edgeToNext.labels })

            val sqli = TaintAnalyzer(analysis.result).analyzeCatalog(JavaSqliCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(25), sqli.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct())
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `selected Java switch arm supplies feasible evidence and excludes constant safe arm`() {
        val file = File("src/test/resources/fixtures/java/catalog/ConstantSwitchSummaryCases.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.javaConstantSwitchSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(JavaCmdiCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(34), findings.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct())
            val evidence = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(evidence.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:java-constant-switch-assignment" in it.edgeToNext.labels })
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `ProcessBuilder list summary stops at destructive mutation`() {
        val file = File("src/test/resources/fixtures/java/catalog/JavaProcessBuilderListCases.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.javaProcessBuilderListSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(JavaCmdiCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(14), findings.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct())
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `Servlet parameter map values remain request controlled`() {
        val file = File("src/test/resources/fixtures/java/catalog/JavaServletParameterMapCases.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.javaServletParameterMapSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(JavaCmdiCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(12), findings.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct())
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `Python list pop shifts only the selected element to index zero`() {
        val file = File("src/test/resources/fixtures/python/local_list_index.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.pythonLocalListIndexSummaryStats.edgesAdded > 0)
            val findings = TaintAnalyzer(analysis.result).analyzeCatalog(PythonCmdiCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(12), findings.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct())
            val evidence = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(evidence.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:python-local-list-index" in it.edgeToNext.labels })
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `Python constant arithmetic and literal match keep only feasible command paths`() {
        val file = File("src/test/resources/fixtures/python/constant_match_cases.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertTrue(analysis.pythonLiteralMatchSummaryStats.edgesAdded > 0)
            val analyzer = TaintAnalyzer(analysis.result)
            val findings = analyzer.analyzeCatalog(PythonCmdiCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(51), findings.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct())
            assertTrue(analyzer.infeasibleConstantBranchPathsSuppressed >= 3)
            val evidence = EvidenceChainBuilder().buildChain(findings.single())
            assertTrue(evidence.steps.any { it.edgeToNext?.provenance == "code_reason_summary" &&
                "code-reason:python-literal-match-assignment" in it.edgeToNext.labels })
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `Java builder content survives append and bounded suffix replacement`() {
        val file = File("src/test/resources/fixtures/java/catalog/StringBuilderContentCases.java").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            assertEquals(2, analysis.javaStringBuilderSummaryStats.edgesAdded)
            assertTrue(analysis.javaStringBuilderSummaryStats.buildersSkipped > 0)
            val analyzer = TaintAnalyzer(analysis.result)
            val findings = analyzer.analyzeCatalog(JavaXssCatalog)
                .filterNot { it.sanitized }
            assertEquals(listOf(12, 20), findings.mapNotNull { it.sink.node.location?.region?.startLine }
                .distinct().sorted())
            assertTrue(analyzer.inferredCallContextPathsSuppressed > 0)
            assertTrue(analyzer.clearedStringBuilderPathsSuppressed > 0)
            assertTrue(findings.any { finding -> EvidenceChainBuilder().buildChain(finding).steps.any {
                it.edgeToNext?.provenance == "code_reason_summary" &&
                    "code-reason:java-stringbuilder-content" in it.edgeToNext.labels
            } })
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }

    @Test
    fun `inferred library calls do not join unrelated servlet methods`() {
        val dir = File("src/test/resources/fixtures/java/catalog").canonicalFile
        val files = listOf("InferredCallContextEarlier.java", "InferredCallContextLater.java")
            .map { File(dir, it) }
        val analysis = analyzeProjectSources(files, dir)
        try {
            val analyzer = TaintAnalyzer(analysis.result)
            val findings = analyzer.analyzeCatalog(JavaXssCatalog).filterNot { it.sanitized }
            assertEquals(2, findings.size)
            for (finding in findings) {
                val file = finding.source.node.location?.artifactLocation?.fileName
                assertEquals(file, finding.sink.node.location?.artifactLocation?.fileName)
                assertTrue(finding.pathNodes.all { node ->
                    node.location?.artifactLocation?.fileName?.let { it == file } != false
                })
            }
            assertTrue(analyzer.inferredCallContextPathsSuppressed > 0)
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }
}
