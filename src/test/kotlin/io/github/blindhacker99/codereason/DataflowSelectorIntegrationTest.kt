package io.github.blindhacker99.codereason

import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import de.fraunhofer.aisec.cpg.graph.calls
import io.github.blindhacker99.codereason.tools.DataflowSelector
import io.github.blindhacker99.codereason.tools.resolveDataflowSelector
import io.github.blindhacker99.codereason.tools.sourceAnchorId
import io.github.blindhacker99.codereason.tools.traceAndBuildChain
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class DataflowSelectorIntegrationTest {
    @Test
    fun `source anchors resolve unchanged Java and Python values after reanalysis`() {
        val root = File("src/test/resources/fixtures/selectors").canonicalFile
        val sources = root.walkTopDown().filter { it.isFile && it.extension in setOf("java", "py") }
            .sortedBy { it.path }.toList()
        fun analyzeAndSelect(previousAnchors: Pair<String, String>?): Pair<String, String> {
            val analysis = analyzeProjectSources(sources, root)
            try {
                val result = analysis.result
                val java = assertNotNull(resolveDataflowSelector(result, DataflowSelector(
                    functionName = "benchmark.selectors.SelectorCases.relay", parameterName = "input"
                ), "source").node)
                val python = assertNotNull(resolveDataflowSelector(result, DataflowSelector(
                    file = "selector_cases.py", line = 5, callName = "consume", argumentIndex = 1
                ), "sink").node)
                val javaAnchor = assertNotNull(sourceAnchorId(java))
                val pythonAnchor = assertNotNull(sourceAnchorId(python))
                assertEquals(java.id, resolveDataflowSelector(result,
                    DataflowSelector(sourceAnchorId = previousAnchors?.first ?: javaAnchor), "source").node?.id)
                assertEquals(python.id, resolveDataflowSelector(result,
                    DataflowSelector(sourceAnchorId = previousAnchors?.second ?: pythonAnchor), "sink").node?.id)
                assertEquals("invalid", resolveDataflowSelector(result,
                    DataflowSelector(sourceAnchorId = javaAnchor, nodeId = java.id.toString()), "source").issue?.status)
                return javaAnchor to pythonAnchor
            } finally {
                analysis.context.executedFrontends.forEach { it.cleanup() }
            }
        }
        val firstAnchors = analyzeAndSelect(null)
        assertEquals(firstAnchors, analyzeAndSelect(firstAnchors))
    }

    @Test
    fun `call argument selection distinguishes SQL text from bound values`() {
        val file = File("src/test/resources/benchmark/cases/python_parameterized_sqli/app.py").canonicalFile
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val result = analysis.result
            val inputCall = result.calls.single { it.name.localName == "get" && it.location?.region?.startLine == 8 }
            val source = assertNotNull(resolveDataflowSelector(result,
                DataflowSelector(nodeId = inputCall.id.toString()), "source").node)
            val query = assertNotNull(resolveDataflowSelector(result,
                DataflowSelector(file = "app.py", line = 11, callName = "execute", argumentIndex = 0),
                "sink").node)
            val boundValues = assertNotNull(resolveDataflowSelector(result,
                DataflowSelector(file = "app.py", line = 11, callName = "execute", argumentIndex = 1),
                "sink").node)
            assertFalse(traceAndBuildChain(source, query, "custom", EvidenceChainBuilder()).reachable)
            assertTrue(traceAndBuildChain(source, boundValues, "custom", EvidenceChainBuilder()).reachable)
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }

    @Test
    fun `selects exact Java and Python values and returns structured ambiguity`() {
        val root = File("src/test/resources/fixtures/selectors").canonicalFile
        val sources = root.walkTopDown().filter { it.isFile && it.extension in setOf("java", "py") }
            .sortedBy { it.path }.toList()
        val analysis = analyzeProjectSources(sources, root)
        try {
            val result = analysis.result
            fun selected(selector: DataflowSelector) =
                assertNotNull(resolveDataflowSelector(result, selector, "value").node)

            val javaParameter = selected(DataflowSelector(
                functionName = "benchmark.selectors.SelectorCases.relay", parameterName = "input"
            ))
            val javaArgument = selected(DataflowSelector(
                file = "SelectorCases.java", line = 5, callName = "consume", argumentIndex = 1
            ))
            assertEquals("input", javaParameter.name.localName)
            assertEquals("input", javaArgument.code)
            assertTrue(traceAndBuildChain(javaParameter, javaArgument, "custom", EvidenceChainBuilder()).reachable)

            val javaConstant = selected(DataflowSelector(
                file = "SelectorCases.java", line = 5, callName = "consume", argumentIndex = 0
            ))
            assertFalse(traceAndBuildChain(javaParameter, javaConstant, "custom", EvidenceChainBuilder()).reachable)

            val pythonParameter = selected(DataflowSelector(
                file = "selector_cases.py", line = 4, parameterName = "user_input"
            ))
            val pythonArgument = selected(DataflowSelector(
                file = "selector_cases.py", line = 5, callName = "consume", argumentIndex = 1
            ))
            assertEquals("user_input", pythonArgument.code)
            assertTrue(traceAndBuildChain(pythonParameter, pythonArgument, "custom", EvidenceChainBuilder()).reachable)

            val functionIssue = assertNotNull(resolveDataflowSelector(result,
                DataflowSelector(functionName = "relay", parameterName = "input"), "source").issue)
            assertEquals("ambiguous", functionIssue.status)
            assertEquals("source", functionIssue.endpoint)
            assertTrue(functionIssue.candidates.size >= 2)
            assertTrue(functionIssue.candidates.all { it.kind == "function" && it.nodeId.isNotBlank() })
            assertTrue(Json.encodeToString(functionIssue).contains("\"candidates\""))

            val callIssue = assertNotNull(resolveDataflowSelector(result,
                DataflowSelector(file = "SelectorCases.java", line = 10, callName = "consume", argumentIndex = 0),
                "sink").issue)
            assertEquals("ambiguous", callIssue.status)
            assertEquals(2, callIssue.totalCandidates)
            assertTrue(callIssue.candidates.all { it.argumentCount == 2 })
            val exactCall = selected(DataflowSelector(callId = callIssue.candidates.first().nodeId, argumentIndex = 0))
            assertNotNull(exactCall.code)

            val missingParam = assertNotNull(resolveDataflowSelector(result,
                DataflowSelector(functionName = "benchmark.selectors.SelectorCases.relay", parameterName = "missing"),
                "source").issue)
            assertEquals("not_found", missingParam.status)
            assertTrue(missingParam.candidates.any { it.position == 0 && it.kind == "parameter" })

            val lineIssue = assertNotNull(resolveDataflowSelector(result,
                DataflowSelector(file = "SelectorCases.java", line = 5), "start").issue)
            assertEquals("ambiguous", lineIssue.status)
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }
}
