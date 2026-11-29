package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.declarations.Parameter
import io.github.blindhacker99.codereason.analysis.TaintAnalyzer
import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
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
}
