package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.expressions.*
import io.github.blindhacker99.codereason.model.AnalysisGap

private data class AliasCreation(val node: Node, val source: Reference, val destination: Node)

private fun aliasCreations(nodes: List<Node>): List<AliasCreation> = nodes.mapNotNull { node ->
    when (node) {
        is Variable -> (node.initializer as? Reference)?.takeUnless { it is MemberAccess }
            ?.let { AliasCreation(node, it, node) }
        is Assign -> {
            val source = (node.rhs.singleOrNull() as? Reference)?.takeUnless { it is MemberAccess }
            val destination = (node.lhs.singleOrNull() as? Reference)?.takeUnless { it is MemberAccess }?.refersTo
            if (source != null && destination != null) AliasCreation(node, source, destination) else null
        }
        else -> null
    }
}

/** A direct alias is an escape from the existing single-name, straight-line summaries. */
internal fun firstLocalAliasEscapeLine(owner: Function?, name: String): Int = owner?.let { function ->
    aliasCreations(function.nodes.filter { enclosingFunction(it) === function }).asSequence()
        .filter { it.source.name.localName == name && it.source.refersTo !== it.destination }
        .mapNotNull { it.node.location?.region?.startLine }.minOrNull()
} ?: Int.MAX_VALUE

internal data class AliasFrontierResult(val gaps: List<AnalysisGap>, val budget: QueryBudget)

/**
 * Diagnostics only: relate visible local stores/mutations to selected read cones through direct
 * assignment aliases. No data-flow edge or runtime alias proof is invented. Reassignments and
 * branches are unioned conservatively; interprocedural/hidden aliases are outside this check.
 */
internal fun localAliasFrontiers(sourceCone: Collection<Node>, sinkCone: Collection<Node>, maxWork: Int): AliasFrontierResult {
    data class Read(val node: Node, val base: Reference, val member: String?)
    val reads = sinkCone.mapNotNull { node ->
        when (node) {
            is MemberAccess -> if ((node.astParent as? Call)?.callee === node) null
                else (node.base as? Reference)?.takeUnless { it is MemberAccess }?.let { Read(node, it, node.name.localName) }
            is Subscription -> (node.arrayExpression as? Reference)?.takeUnless { it is MemberAccess }
                ?.let { Read(node, it, null) }
            is MemberCall -> if (node.name.localName in setOf("get", "getOrDefault", "peek", "first", "last", "elementAt"))
                (node.base as? Reference)?.takeUnless { it is MemberAccess }?.let { Read(node, it, null) } else null
            else -> null
        }
    }.groupBy { enclosingFunction(it.node) }
    var used = 0
    var limited = false
    val aliases = mutableMapOf<Function, Map<Node, Set<Node>>>()
    fun groups(owner: Function): Map<Node, Set<Node>> = aliases.getOrPut(owner) {
        val selected = owner.nodes.asSequence().filter { enclosingFunction(it) === owner }.take((maxWork - used).coerceAtLeast(0) + 1).toList()
        val remaining = (maxWork - used).coerceAtLeast(0)
        if (selected.size > remaining) limited = true
        val bounded = selected.take(remaining)
        used += bounded.size
        val links = mutableMapOf<Node, MutableSet<Node>>()
        for (creation in aliasCreations(bounded)) {
            val source = creation.source.refersTo ?: continue
            links.getOrPut(source) { linkedSetOf() }.add(creation.destination)
            links.getOrPut(creation.destination) { linkedSetOf() }.add(source)
        }
        val result = mutableMapOf<Node, Set<Node>>()
        for (root in links.keys) {
            if (root in result) continue
            val component = linkedSetOf(root)
            val queue = ArrayDeque<Node>().apply { add(root) }
            while (queue.isNotEmpty()) links[queue.removeFirst()].orEmpty().forEach { if (component.add(it)) queue.add(it) }
            component.forEach { result[it] = component }
        }
        result
    }
    fun sameObject(a: Reference, b: Reference, owner: Function): Boolean {
        val left = a.refersTo ?: return false
        val right = b.refersTo ?: return false
        return left === right || right in groups(owner)[left].orEmpty()
    }
    val gaps = linkedMapOf<String, AnalysisGap>()
    for (node in sourceCone) {
        val owner = enclosingFunction(node) ?: continue
        val candidates = reads[owner].orEmpty()
        if (candidates.isEmpty()) continue
        val store = generateSequence(node) { it.astParent }.takeWhile { it !== owner }
            .filterIsInstance<Assign>().firstOrNull()
        val field = store?.lhs?.singleOrNull() as? MemberAccess
        val base = field?.base as? Reference
        if (store != null && field != null && base != null && base !is MemberAccess &&
            store.rhs.any { node === it || node in it.nodes } && candidates.any {
                it.member == field.name.localName && sameObject(base, it.base, owner)
            }) {
            val gap = gapAt(store, "LOCAL_HEAP_ALIAS_EFFECT_NOT_MODELED")
                .copy(relevance = "SOURCE_STORE_MATCHES_TARGET_MEMBER_THROUGH_LOCAL_ALIAS")
            gaps[gap.nodeId] = gap
        }
        val mutation = node as? MemberCall ?: continue
        if (mutation.name.localName !in setOf("add", "append", "extend", "insert", "put", "set", "clear", "pop", "remove")) continue
        val receiver = (mutation.base as? Reference)?.takeUnless { it is MemberAccess } ?: continue
        if (candidates.any { it.member == null && sameObject(receiver, it.base, owner) }) {
            val gap = gapAt(mutation, "LOCAL_COLLECTION_ALIAS_EFFECT_NOT_MODELED")
                .copy(relevance = "SOURCE_MUTATION_MATCHES_TARGET_CONTAINER_THROUGH_LOCAL_ALIAS")
            gaps[gap.nodeId] = gap
        }
    }
    return AliasFrontierResult(gaps.values.toList(), QueryBudget("local_alias_nodes", maxWork, used, limited))
}
