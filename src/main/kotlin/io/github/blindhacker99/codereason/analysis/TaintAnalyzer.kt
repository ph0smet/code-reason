package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.declarations.Parameter
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Construction
import de.fraunhofer.aisec.cpg.graph.expressions.Return
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.expressions.Literal
import de.fraunhofer.aisec.cpg.query.QueryTree
import de.fraunhofer.aisec.cpg.query.dataFlow
import de.fraunhofer.aisec.cpg.query.May
import io.github.blindhacker99.codereason.catalog.SourceSinkCatalog
import io.github.blindhacker99.codereason.catalog.TaintKind
import io.github.blindhacker99.codereason.catalog.TaintSpec
import io.github.blindhacker99.codereason.model.AnalysisGap
import io.github.blindhacker99.codereason.model.CatalogCoverage
import io.github.blindhacker99.codereason.model.CatalogMatchLocation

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
    private enum class PathDecision { ACCEPTED, INFERRED_CONTEXT, REJECTED }
    private val constantBranchFilter = ConstantBranchFilter(result)
    private val memberCalls by lazy { result.calls.filterIsInstance<MemberCall>() }
    private val concreteCallRelations by lazy {
        result.calls.flatMap { call ->
            val caller = enclosingFunction(call) ?: return@flatMap emptyList()
            call.invokes.filterNot { it.isInferred }.map { target -> caller to target }
        }.toSet()
    }
    var infeasibleConstantBranchPathsSuppressed: Int = 0
        private set
    var inferredCallContextPathsSuppressed: Int = 0
        private set
    var clearedStringBuilderPathsSuppressed: Int = 0
        private set
    var distinctMapKeyPathsSuppressed: Int = 0
        private set
    var localAlternativeQueriesAttempted: Int = 0
        private set
    var localAlternativePathsRecovered: Int = 0
        private set
    var localAlternativeQueriesSkippedByBudget: Int = 0
        private set
    private val springHandlerIds by lazy {
        EntryPointFinder(result).findEntryPoints("http")
            .filter { it.framework == "spring" }
            .map { it.functionId }.toSet()
    }
    private val flaskHandlerIds by lazy {
        EntryPointFinder(result).findEntryPoints("http")
            .filter { it.framework == "flask" }
            .map { it.functionId }.toSet()
    }

    fun coverage(catalog: SourceSinkCatalog): CatalogCoverage {
        val sources = findMatchingNodes(catalog.sources)
        val sinks = findMatchingNodes(catalog.sinks)
        val extension = if (catalog.language.name == "JAVA") ".java" else ".py"
        val calls = result.calls.filter { it.location?.artifactLocation?.fileName?.endsWith(extension) == true }
        val gaps = calls.mapNotNull { call ->
            val reason = when {
                call.invokes.isEmpty() -> "NO_TARGET"
                call.invokes.all { it.isInferred } -> "INFERRED_TARGET_ONLY"
                else -> return@mapNotNull null
            }
            AnalysisGap(call.id.toString(), reason, call.code?.take(160),
                call.location?.artifactLocation?.fileName, call.location?.region?.startLine)
        }
        fun example(match: MatchedNode) = CatalogMatchLocation(
            spec = match.spec.fqn,
            nodeId = match.node.id.toString(),
            file = match.node.location?.artifactLocation?.fileName,
            line = match.node.location?.region?.startLine,
            code = match.node.code?.take(160),
        )
        return CatalogCoverage(
            language = catalog.language.name.lowercase(),
            vulnClass = catalog.vulnClass.name.lowercase(),
            sourceCandidates = sources.size,
            sinkCandidates = sinks.size,
            matchedSourcesBySpec = sources.groupingBy { it.spec.fqn }.eachCount(),
            matchedSinksBySpec = sinks.groupingBy { it.spec.fqn }.eachCount(),
            sourceExamples = sources.take(10).map(::example),
            sinkExamples = sinks.take(10).map(::example),
            sourceExamplesTruncated = sources.size > 10,
            sinkExamplesTruncated = sinks.size > 10,
            unresolvedCalls = gaps.count { it.reason == "NO_TARGET" },
            inferredOnlyCalls = gaps.count { it.reason == "INFERRED_TARGET_ONLY" },
            callGapExamples = gaps.take(10),
            callGapExamplesTruncated = gaps.size > 10,
            status = when {
                sources.isEmpty() -> "no_catalog_source"
                sinks.isEmpty() -> "no_catalog_sink"
                gaps.isNotEmpty() -> "partial_call_resolution"
                else -> "catalog_matches_observed"
            },
            limitations = listOf("REFLECTION_AND_DYNAMIC_LOADING_NOT_PROVEN_COMPLETE", "LIBRARY_SUMMARIES_PARTIAL"),
        )
    }

    fun analyzeCatalog(catalog: SourceSinkCatalog): List<RawFinding> {
        val sourceNodes = findMatchingNodes(catalog.sources)
        val sinkNodes = findMatchingNodes(catalog.sinks)

        if (sourceNodes.isEmpty() || sinkNodes.isEmpty()) {
            return emptyList()
        }

        val findings = linkedMapOf<Pair<Node, Node>, RawFinding>()
        val sinkNodeSet = sinkNodes.map { it.node }.toSet()
        fun record(source: MatchedNode, sink: MatchedNode, pathNodes: List<Node>, tree: QueryTree<Boolean>): PathDecision {
            if (crossesDistinctConstantMapKeys(pathNodes)) {
                distinctMapKeyPathsSuppressed++
                return PathDecision.REJECTED
            }
            if (crossesInferredCallContext(pathNodes)) {
                inferredCallContextPathsSuppressed++
                return PathDecision.INFERRED_CONTEXT
            }
            if (crossesClearedStringBuilder(pathNodes)) {
                clearedStringBuilderPathsSuppressed++
                return PathDecision.REJECTED
            }
            if (constantBranchFilter.isInfeasible(pathNodes)) {
                infeasibleConstantBranchPathsSuppressed++
                return PathDecision.REJECTED
            }
            if (sink.spec.fqn == "flask.response.return" && flowsThroughFlaskHeaders(pathNodes))
                return PathDecision.REJECTED
            val sanitized = checkSanitization(pathNodes, catalog)
            val candidate = RawFinding(source, sink, tree, sanitized, catalog, pathNodes)
            val key = source.node to sink.node
            val previous = findings[key]
            // Preserve an unsanitized path if both sanitized and unsanitized paths reach the sink.
            if (previous == null ||
                (previous.sanitized && !candidate.sanitized) ||
                (previous.sanitized == candidate.sanitized && candidate.pathNodes.size < previous.pathNodes.size)) {
                findings[key] = candidate
            }
            return PathDecision.ACCEPTED
        }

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
                val localAlternatives = linkedSetOf<MatchedNode>()
                val sourceFile = source.node.location?.artifactLocation?.fileName
                for ((sink, pathNodes) in hitSinks) {
                    val decision = record(source, sink, pathNodes, queryResult)
                    if (decision == PathDecision.INFERRED_CONTEXT && sourceFile != null &&
                        sink.node.location?.artifactLocation?.fileName == sourceFile) {
                        localAlternatives.add(sink)
                    }
                }
                val unresolved = localAlternatives.filter { (source.node to it.node) !in findings }
                localAlternativeQueriesSkippedByBudget += (unresolved.size - 8).coerceAtLeast(0)
                for (sink in unresolved.take(8)) {
                    localAlternativeQueriesAttempted++
                    val localResult = dataFlow(
                        startNode = source.node,
                        direction = Forward(GraphToFollow.DFG),
                        type = May,
                        scope = Interprocedural(),
                        earlyTermination = { candidate ->
                            candidate.location?.artifactLocation?.fileName?.let { it != sourceFile } == true
                        },
                        predicate = { candidate -> candidate === sink.node },
                    )
                    if (!localResult.value) continue
                    val recovered = extractHitSinks(localResult, listOf(sink)).any { (hit, path) ->
                        record(source, hit, path, localResult) == PathDecision.ACCEPTED
                    }
                    if (recovered) localAlternativePathsRecovered++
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
            val extension = if (spec.language.name == "JAVA") ".java" else ".py"
            fun inLanguage(node: Node) = node.location?.artifactLocation?.fileName?.endsWith(extension) == true
            when (spec.kind) {
                TaintKind.SOURCE -> {
                    result.calls.filter(::inLanguage).forEach { call ->
                        add(call, spec, matchCallScore(call, spec))
                    }
                    result.functions.filter(::inLanguage).forEach { func ->
                        func.parameters.forEach { param ->
                            if (matchesParamSpec(param, func, spec)) add(param, spec, 100)
                        }
                    }
                }
                TaintKind.SINK -> {
                    result.calls.filter(::inLanguage).forEach { call ->
                        val node = if (spec.paramIndex != null) call.arguments.getOrNull(spec.paramIndex) else call
                        if (node != null) add(node, spec, matchCallScore(call, spec))
                    }
                    if (spec.fqn == "flask.response.return") {
                        result.nodes.filterIsInstance<Return>().filter(::inLanguage).forEach { statement ->
                            val function = generateSequence(statement.astParent) { it.astParent }
                                .filterIsInstance<Function>().firstOrNull()
                            if (function?.id?.toString() in flaskHandlerIds) {
                                statement.returnValue?.let { add(it, spec, 100) }
                            }
                        }
                    }
                }
                TaintKind.SANITIZER -> {
                    result.calls.filter(::inLanguage).forEach { call ->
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
        if (call is Construction && spec.fqn.endsWith(".<init>")) {
            val className = spec.fqn.removeSuffix(".<init>")
            if (call.instantiates?.name?.toString() == className || call.type.name.toString() == className) return 95
        }
        // Prefer resolved names and receiver-qualified source text over a local-name fallback.
        val actual = call.name.toString()
        if (actual == spec.fqn || actual.endsWith(".${spec.fqn}")) return 100
        if (call.invokes.any { it.name.toString() == spec.fqn || it.name.toString().endsWith(".${spec.fqn}") }) return 95
        val codeName = call.code?.substringBefore('(')?.trim().orEmpty()
        if (codeName.count { it == '.' } >= 1 && spec.fqn.endsWith(".$codeName")) return 80
        if (actual.count { it == '.' } >= 1 && spec.fqn.endsWith(".$actual")) return 70
        if (spec.language == io.github.blindhacker99.codereason.catalog.LanguageProfile.PYTHON &&
            spec.kind == TaintKind.SOURCE &&
            spec.fqn.substringAfterLast('.') in setOf("get", "getlist", "keys")) {
            val expectedReceiver = when {
                spec.fqn.startsWith("flask.request.") -> spec.fqn.removePrefix("flask.")
                spec.fqn.startsWith("django.http.request.HttpRequest.") ->
                    "request." + spec.fqn.removePrefix("django.http.request.HttpRequest.")
                else -> null
            }
            return if (expectedReceiver != null && codeName.endsWith(expectedReceiver)) 60 else 0
        }
        return if (call.name.localName == spec.fqn.substringAfterLast('.')) 10 else 0
    }

    private fun crossesDistinctConstantMapKeys(path: List<Node>): Boolean {
        val subscript = Regex("""^([A-Za-z_]\w*)\[['"]([^'"]+)['"]\]$""")
        val memberGet = Regex("""^([A-Za-z_]\w*)\.get\(['"]([^'"]+)['"]\)$""")
        fun key(code: String) = subscript.matchEntire(code) ?: memberGet.matchEntire(code)
        for (index in path.indices) {
            val first = key(path[index].code?.trim().orEmpty()) ?: continue
            for (next in index + 1 until path.size) {
                val code = path[next].code?.trim().orEmpty()
                val second = key(code)
                if (second != null) {
                    if (first.groupValues[1] == second.groupValues[1] &&
                        first.groupValues[2] != second.groupValues[2]) return true
                    break
                }
                // Only suppress a direct imprecise container hop, not an explicit copy or transform.
                if (code != first.groupValues[1]) break
            }
        }
        return false
    }

    /** An inferred library body must return to the same concrete function that entered it. */
    private fun crossesInferredCallContext(path: List<Node>): Boolean {
        var priorConcrete: Function? = null
        var throughInferred = false
        for (node in path) {
            val owner = (node as? Function) ?: enclosingFunction(node) ?: continue
            if (owner.isInferred) {
                throughInferred = true
            } else {
                if (throughInferred && priorConcrete != null && priorConcrete !== owner &&
                    (priorConcrete to owner) !in concreteCallRelations &&
                    (owner to priorConcrete) !in concreteCallRelations) return true
                priorConcrete = owner
                throughInferred = false
            }
        }
        return false
    }

    private fun crossesClearedStringBuilder(path: List<Node>): Boolean = path.any { node ->
        val conversion = node as? MemberCall ?: return@any false
        if (conversion.name.localName != "toString") return@any false
        val builder = (conversion.base as? Reference)?.refersTo as? Variable ?: return@any false
        if (builder.type.name.toString() != "java.lang.StringBuilder") return@any false
        val owner = enclosingFunction(conversion) ?: return@any false
        val file = conversion.location?.artifactLocation?.fileName ?: return@any false
        val end = conversion.location?.region?.startLine ?: return@any false
        val start = builder.location?.region?.startLine ?: return@any false
        val reset = memberCalls.filter { call ->
            call.name.localName == "setLength" && enclosingFunction(call) === owner &&
                call.location?.artifactLocation?.fileName == file &&
                call.location?.region?.startLine?.let { it in (start + 1)..<end } == true &&
                (call.base as? Reference)?.refersTo === builder &&
                ((call.arguments.singleOrNull() as? Literal<*>)?.value as? Number)?.toLong() == 0L
        }.maxByOrNull { it.location?.region?.startLine ?: 0 } ?: return@any false
        val resetLine = reset.location?.region?.startLine ?: return@any false
        memberCalls.none { call ->
            call.name.localName in setOf("append", "insert", "replace") &&
                enclosingFunction(call) === owner && call.location?.artifactLocation?.fileName == file &&
                call.location?.region?.startLine?.let { it in (resetLine + 1)..<end } == true &&
                (call.base as? Reference)?.refersTo === builder
        }
    }

    private fun flowsThroughFlaskHeaders(path: List<Node>): Boolean {
        if (path.none { it is Call && it.name.localName == "make_response" }) return false
        fun compact(code: String?) = code.orEmpty().filterNot { it.isWhitespace() }
        return path.zipWithNext().any { (header, tuple) ->
            val headerCode = compact(header.code)
            val tupleCode = compact(tuple.code)
            headerCode.startsWith("{") && headerCode.contains(':') &&
                tupleCode.startsWith("(") && tupleCode.contains(",$headerCode")
        }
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
