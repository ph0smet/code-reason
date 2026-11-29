package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.declarations.Parameter
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.query.QueryTree
import de.fraunhofer.aisec.cpg.query.dataFlow
import de.fraunhofer.aisec.cpg.query.May
import io.github.blindhacker99.codereason.catalog.SourceSinkCatalog
import io.github.blindhacker99.codereason.catalog.TaintKind
import io.github.blindhacker99.codereason.catalog.TaintSpec

data class MatchedNode(
    val node: Node,
    val spec: TaintSpec,
)

data class RawFinding(
    val source: MatchedNode,
    val sink: MatchedNode,
    val queryTree: QueryTree<Boolean>,
    val sanitized: Boolean,
    val catalog: SourceSinkCatalog,
    val pathNodes: List<Node>,
)

class TaintAnalyzer(private val result: TranslationResult) {
    private val springHandlerIds by lazy {
        EntryPointFinder(result).findEntryPoints("http")
            .filter { it.framework == "spring" }
            .map { it.functionId }.toSet()
    }

    fun analyzeCatalog(catalog: SourceSinkCatalog): List<RawFinding> {
        val sourceNodes = findMatchingNodes(catalog.sources)
        val sinkNodes = findMatchingNodes(catalog.sinks)

        if (sourceNodes.isEmpty() || sinkNodes.isEmpty()) {
            return emptyList()
        }

        val findings = linkedMapOf<Pair<Node, Node>, RawFinding>()
        val sinkNodeSet = sinkNodes.map { it.node }.toSet()

        for (source in sourceNodes) {
            val queryResult = dataFlow(
                startNode = source.node,
                direction = Forward(GraphToFollow.DFG),
                type = May,
                scope = Interprocedural(),
                predicate = { candidate -> candidate in sinkNodeSet },
            )

            if (queryResult.value) {
                val hitSinks = extractHitSinks(queryResult, sinkNodes)
                for ((sink, pathNodes) in hitSinks) {
                    val sanitized = checkSanitization(pathNodes, catalog)
                    val candidate = RawFinding(
                        source = source,
                        sink = sink,
                        queryTree = queryResult,
                        sanitized = sanitized,
                        catalog = catalog,
                        pathNodes = pathNodes,
                    )
                    val key = source.node to sink.node
                    val previous = findings[key]
                    // Preserve an unsanitized path if both sanitized and unsanitized paths reach the sink.
                    if (previous == null ||
                        (previous.sanitized && !candidate.sanitized) ||
                        (previous.sanitized == candidate.sanitized && candidate.pathNodes.size < previous.pathNodes.size)) {
                        findings[key] = candidate
                    }
                }
            }
        }

        return findings.values.toList()
    }

    private fun findMatchingNodes(specs: List<TaintSpec>): List<MatchedNode> {
        val matched = linkedMapOf<Node, Pair<Int, MatchedNode>>()

        fun add(node: Node, spec: TaintSpec, score: Int) {
            if (score <= 0) return
            val previous = matched[node]
            if (previous == null || score > previous.first) matched[node] = score to MatchedNode(node, spec)
        }

        for (spec in specs) {
            when (spec.kind) {
                TaintKind.SOURCE -> {
                    result.calls.forEach { call ->
                        add(call, spec, matchCallScore(call, spec))
                    }
                    result.functions.forEach { func ->
                        func.parameters.forEach { param ->
                            if (matchesParamSpec(param, func, spec)) add(param, spec, 100)
                        }
                    }
                }
                TaintKind.SINK -> {
                    result.calls.forEach { call ->
                        val node = if (spec.paramIndex != null) call.arguments.getOrNull(spec.paramIndex) else call
                        if (node != null) add(node, spec, matchCallScore(call, spec))
                    }
                }
                TaintKind.SANITIZER -> {
                    result.calls.forEach { call ->
                        add(call, spec, matchCallScore(call, spec))
                    }
                }
            }
        }

        return matched.values.map { it.second }
    }

    private fun matchesSpec(call: Call, spec: TaintSpec): Boolean {
        return matchCallScore(call, spec) > 0
    }

    private fun matchesParamSpec(param: Parameter, func: Function, spec: TaintSpec): Boolean {
        if (spec.fqn != "org.springframework.web.bind.annotation.RequestParam") return false
        if (func.id.toString() !in springHandlerIds) return false
        return param.annotations.any { it.name.localName == "RequestParam" } ||
            Regex("^\\s*@(?:[\\w.]+\\.)?RequestParam\\b").containsMatchIn(param.code.orEmpty())
    }

    private fun matchCallScore(call: Call, spec: TaintSpec): Int {
        // Prefer resolved names and receiver-qualified source text over a local-name fallback.
        val actual = call.name.toString()
        if (actual == spec.fqn || actual.endsWith(".${spec.fqn}")) return 100
        if (call.invokes.any { it.name.toString() == spec.fqn || it.name.toString().endsWith(".${spec.fqn}") }) return 95
        val codeName = call.code?.substringBefore('(')?.trim().orEmpty()
        if (codeName.count { it == '.' } >= 1 && spec.fqn.endsWith(".$codeName")) return 80
        if (actual.count { it == '.' } >= 1 && spec.fqn.endsWith(".$actual")) return 70
        return if (call.name.localName == spec.fqn.substringAfterLast('.')) 10 else 0
    }

    private fun extractHitSinks(
        queryTree: QueryTree<Boolean>,
        sinkNodes: List<MatchedNode>,
    ): List<Pair<MatchedNode, List<Node>>> {
        val results = mutableListOf<Pair<MatchedNode, List<Node>>>()
        val sinkNodeSet = sinkNodes.associateBy { it.node }

        extractPathsFromQueryTree(queryTree) { pathNodes ->
            val lastNode = pathNodes.lastOrNull()
            if (lastNode != null) {
                val matchedSink = sinkNodeSet[lastNode]
                if (matchedSink != null) {
                    results.add(matchedSink to pathNodes)
                }
            }
        }

        return results
    }

    private fun extractPathsFromQueryTree(
        queryTree: QueryTree<Boolean>,
        collector: (List<Node>) -> Unit,
    ) {
        // CPG query paths interleave Node objects with edge objects (e.g.
        // ContextSensitiveDataflow) since the main-SNAPSHOT API change.
        // filterIsInstance<Node>() drops the edges so downstream code sees a
        // clean List<Node>; an unchecked cast here would silently accept an
        // edge as a Node and ClassCastException at the call site.
        if (queryTree.value) {
            for (child in queryTree.children) {
                if (child.value == true) {
                    for (pathChild in child.children) {
                        val pathValue = pathChild.value
                        if (pathValue is List<*>) {
                            val nodes = pathValue.filterIsInstance<Node>()
                            if (nodes.isNotEmpty()) {
                                collector(nodes)
                            }
                        }
                    }
                }
            }
        }
    }

    private fun checkSanitization(
        pathNodes: List<Node>,
        catalog: SourceSinkCatalog,
    ): Boolean {
        if (catalog.sanitizers.isEmpty()) return false

        // Check if any node in the taint path is a sanitizer
        return pathNodes.any { node ->
            if (node is Call) {
                catalog.sanitizers.any { sanitizerSpec ->
                    matchesSpec(node, sanitizerSpec)
                }
            } else {
                false
            }
        }
    }
}
