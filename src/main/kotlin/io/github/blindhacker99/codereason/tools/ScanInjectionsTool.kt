package io.github.blindhacker99.codereason.tools

import io.github.blindhacker99.codereason.analysis.ConfidenceScorer
import io.github.blindhacker99.codereason.analysis.EvidenceChainBuilder
import io.github.blindhacker99.codereason.analysis.TaintAnalyzer
import io.github.blindhacker99.codereason.catalog.CatalogRegistry
import io.github.blindhacker99.codereason.catalog.LanguageProfile
import io.github.blindhacker99.codereason.catalog.VulnClass
import io.github.blindhacker99.codereason.model.*
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import de.fraunhofer.aisec.cpg.passes.Description
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

@Serializable
data class ScanInjectionsPayload(
    @Description("Vulnerability classes to scan for: sqli, xss, cmdi. If omitted, scans all.")
    val vulnClasses: List<String>? = null,
    @Description("Minimum severity to include: info, low, medium, high, critical. Default: low.")
    val severityThreshold: String? = null,
    @Description("Maximum findings per page, 1-100. Default: 50.")
    val limit: Int? = null,
    @Description("Finding ID returned as nextCursor by the previous page.")
    val cursor: String? = null,
)

fun Server.addScanInjectionsTool() {
    addTool<ScanInjectionsPayload>(
        name = "reason_scan_injections",
        description =
            "Scan for injection vulnerabilities (SQLi, XSS, Command Injection) using taint analysis " +
            "with pre-configured source/sink/sanitizer definitions. Returns bounded pages, stable finding IDs, " +
                "and catalog/call-resolution coverage diagnostics. A missing finding does not prove safety. " +
                "Requires reason_analyze_project to be called first.",
    ) { payload ->
        val result = requireAnalysisResult()
        val analyzer = TaintAnalyzer(result)
        val chainBuilder = EvidenceChainBuilder()

        val requestedClasses = payload.vulnClasses?.map { vc ->
            VulnClass.entries.find { it.name.equals(vc, ignoreCase = true) }
                ?: throw IllegalArgumentException(
                    "Unknown vuln class: $vc. Valid: ${VulnClass.entries.map { it.name.lowercase() }}"
                )
        }

        val severityThreshold = payload.severityThreshold?.lowercase() ?: "low"
        val severityOrder = listOf("info", "low", "medium", "high", "critical")
        require(severityThreshold in severityOrder) { "severityThreshold must be info, low, medium, high, or critical" }
        val minSeverityIndex = severityOrder.indexOf(severityThreshold)
        val limit = payload.limit ?: 50
        require(limit in 1..100) { "limit must be 1..100" }

        val catalogs = CatalogRegistry.getCatalogs(vulnClass = null, language = null)
            .filter { requestedClasses == null || it.vulnClass in requestedClasses }

        val allFindings = linkedMapOf<String, Finding>()
        val coverage = if (payload.cursor == null) catalogs.map { analyzer.coverage(it) } else emptyList()

        for (catalog in catalogs) {
            val rawFindings = analyzer.analyzeCatalog(catalog)

            for (raw in rawFindings) {
                val severity = ConfidenceScorer.severity(raw)
                val severityIndex = severityOrder.indexOf(severity)

                if (severityIndex < minSeverityIndex) continue

                val chain = chainBuilder.buildChain(raw)
                val findingId = stableFindingId(catalog.vulnClass.name, chain.source, chain.sink)
                val preview = raw.pathNodes
                    .take(12)
                    .mapNotNull { it.code?.take(40) }
                    .joinToString(" -> ") + if (raw.pathNodes.size > 12) " -> …" else ""

                val finding = Finding(
                        id = findingId,
                        vulnClass = catalog.vulnClass.name.lowercase(),
                        cweId = catalog.vulnClass.cweId,
                        cweName = catalog.vulnClass.cweName,
                        severity = severity,
                        confidence = chain.reasoning.confidence,
                        source = chain.source,
                        sink = chain.sink,
                        sanitizerPresent = raw.sanitized,
                        summary = buildSummary(raw, chain),
                        evidenceChainPreview = preview,
                        modelsUsed = chain.modelsUsed,
                    )
                val previous = allFindings[findingId]
                if (previous == null || (previous.sanitizerPresent && !finding.sanitizerPresent) ||
                    (previous.sanitizerPresent == finding.sanitizerPresent && finding.evidenceChainPreview.length < previous.evidenceChainPreview.length)) {
                    allFindings[findingId] = finding
                }
            }
        }

        // Store findings for later detail retrieval
        val ordered = allFindings.values.sortedWith(compareBy(
            { it.source.file ?: "" }, { it.source.line ?: 0 },
            { it.sink.file ?: "" }, { it.sink.line ?: 0 }, { it.vulnClass }, { it.id },
        ))
        lastScanFindings = ordered

        val (page, nextCursor) = paginateFindings(ordered, payload.cursor, limit)

        val bySeverity = ordered.groupBy { it.severity }.mapValues { it.value.size }
        val byVulnClass = ordered.groupBy { it.vulnClass }.mapValues { it.value.size }

        val scanResult = ScanResult(
            summary = ScanSummary(
                totalFindings = ordered.size,
                bySeverity = bySeverity,
                byVulnClass = byVulnClass,
                returnedFindings = page.size,
                status = if (ordered.isEmpty()) "no_path_observed" else "findings_observed",
                infeasibleConstantBranchPathsSuppressed = analyzer.infeasibleConstantBranchPathsSuppressed,
                inferredCallContextPathsSuppressed = analyzer.inferredCallContextPathsSuppressed,
                clearedStringBuilderPathsSuppressed = analyzer.clearedStringBuilderPathsSuppressed,
                distinctMapKeyPathsSuppressed = analyzer.distinctMapKeyPathsSuppressed,
                localAlternativeQueriesAttempted = analyzer.localAlternativeQueriesAttempted,
                localAlternativePathsRecovered = analyzer.localAlternativePathsRecovered,
                localAlternativeQueriesSkippedByBudget = analyzer.localAlternativeQueriesSkippedByBudget,
            ),
            findings = page,
            coverage = coverage,
            nextCursor = nextCursor,
        )

        CallToolResult(
            content = listOf(TextContent(Json.encodeToString(scanResult)))
        )
    }
}

// Cache for findings so reason_get_finding_detail can retrieve them
var lastScanFindings: List<Finding> = emptyList()

internal fun paginateFindings(findings: List<Finding>, cursor: String?, limit: Int): Pair<List<Finding>, String?> {
    require(limit in 1..100) { "limit must be 1..100" }
    val start = if (cursor == null) 0 else {
        val index = findings.indexOfFirst { it.id == cursor }
        require(index >= 0) { "Unknown cursor; restart this scan from the first page" }
        index + 1
    }
    val page = findings.drop(start).take(limit)
    val nextCursor = if (start + page.size < findings.size) page.lastOrNull()?.id else null
    return page to nextCursor
}

/** Stable for the same source and sink coordinates across repeated analysis of one checkout. */
internal fun stableFindingId(vulnClass: String, source: LocationInfo, sink: LocationInfo): String {
    fun key(location: LocationInfo): String = listOf(
        location.file?.replace('\\', '/') ?: "",
        location.line?.toString() ?: "",
        location.column?.toString() ?: "",
        location.code ?: "",
    ).joinToString("\u0000")
    val input = "$vulnClass\u0000${key(source)}\u0000${key(sink)}"
    val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(StandardCharsets.UTF_8))
    return "finding-" + digest.take(12).joinToString("") { "%02x".format(it.toInt() and 0xff) }
}

private fun buildSummary(
    raw: io.github.blindhacker99.codereason.analysis.RawFinding,
    chain: io.github.blindhacker99.codereason.model.EvidenceChain,
): String {
    val sourceDesc = raw.source.spec.description
    val sinkDesc = raw.sink.spec.description
    val vulnName = raw.catalog.vulnClass.cweName
    val sanitizerNote = if (raw.sanitized) {
        " A configured sanitizer was observed on this graph path."
    } else {
        " No configured sanitizer was observed on this graph path."
    }

    return "Potential $vulnName: the CPG connects $sourceDesc to $sinkDesc " +
        "through ${chain.pathLength} nodes.$sanitizerNote"
}
