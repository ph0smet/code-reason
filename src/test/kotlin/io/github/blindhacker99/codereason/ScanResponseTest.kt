package io.github.blindhacker99.codereason

import io.github.blindhacker99.codereason.model.Finding
import io.github.blindhacker99.codereason.model.LocationInfo
import io.github.blindhacker99.codereason.tools.paginateFindings
import io.github.blindhacker99.codereason.tools.stableFindingId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class ScanResponseTest {
    @Test
    fun `finding IDs ignore ephemeral graph IDs and pages cover every result`() {
        val source = LocationInfo("ephemeral-a", "request.getParameter(\"x\")", "/repo/A.java", 12, 4, "input")
        val sink = LocationInfo("ephemeral-b", "sql", "/repo/A.java", 20, 8, "query")
        val stableId = stableFindingId("SQLI", source, sink)
        assertEquals(stableId, stableFindingId("SQLI", source.copy(nodeId = "new-a"), sink.copy(nodeId = "new-b")))
        assertNotEquals(stableId, stableFindingId("SQLI", source, sink.copy(line = 21)))

        val findings = (1..5).map { index ->
            Finding("finding-$index", "sqli", 89, "SQL Injection", "high", 0.8,
                source, sink, false, "summary", "preview")
        }
        val first = paginateFindings(findings, null, 2)
        val second = paginateFindings(findings, first.second, 2)
        val third = paginateFindings(findings, second.second, 2)
        assertEquals(findings, first.first + second.first + third.first)
        assertEquals(null, third.second)
        assertFailsWith<IllegalArgumentException> { paginateFindings(findings, "unknown", 2) }
    }
}
