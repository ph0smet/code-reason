package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

data class PythonConfigParserSummaryStats(val edgesAdded: Int, val unsupportedOperations: Int)

/** Tracks literal section/key writes and reads on a local, empty ConfigParser instance. */
fun addPythonConfigParserSummaries(result: TranslationResult): PythonConfigParserSummaryStats {
    val calls = result.nodes.filterIsInstance<MemberCall>()
    val assignments = result.nodes.filterIsInstance<Assign>()
    val constructorPattern = Regex("""^\s*([A-Za-z_]\w*)\s*=\s*(?:configparser\.)?ConfigParser\(\s*\)\s*$""")
    var added = 0
    var unsupported = 0
    for (constructor in assignments) {
        val name = constructorPattern.matchEntire(constructor.code.orEmpty())?.groupValues?.get(1) ?: continue
        val file = constructor.location?.artifactLocation?.sourcePath ?: continue
        if (!file.endsWith(".py")) continue
        val owner = enclosingFunction(constructor) ?: continue
        val line = constructor.location?.region?.startLine ?: continue
        val reassignment = assignments.asSequence().filter { it !== constructor &&
            it.location?.artifactLocation?.sourcePath == file && enclosingFunction(it) == owner &&
            it.location?.region?.startLine?.let { at -> at > line } == true &&
            Regex("""^\s*${Regex.escape(name)}\s*=""").containsMatchIn(it.code.orEmpty()) }
            .mapNotNull { it.location?.region?.startLine }.minOrNull() ?: Int.MAX_VALUE
        val operations = calls.filter { call ->
            call.location?.artifactLocation?.sourcePath == file &&
                call.location?.region?.startLine?.let { it > line && it < reassignment } == true &&
                enclosingFunction(call) == owner &&
                (call.base as? Reference)?.name?.localName == name
        }.sortedWith(compareBy({ it.location?.region?.startLine ?: Int.MAX_VALUE },
            { it.location?.region?.startColumn ?: Int.MAX_VALUE }))
        if (operations.size > 100) { unsupported++; continue }

        val values = mutableMapOf<Pair<String, String>, de.fraunhofer.aisec.cpg.graph.Node>()
        for (call in operations) {
            fun literal(index: Int): String? {
                val code = call.arguments.getOrNull(index)?.code?.trim() ?: return null
                return code.takeIf { it.length >= 2 && it.first() == it.last() && it.first() in "\"'" }
                    ?.substring(1, code.length - 1)
            }
            when (call.name.localName) {
                "add_section", "has_section", "has_option", "sections", "options" -> Unit
                "set" -> {
                    val section = literal(0)
                    val key = literal(1)
                    val value = call.arguments.getOrNull(2)
                    if (section == null || key == null || value == null) { unsupported++; break }
                    values[section to key] = value
                }
                "get" -> {
                    val section = literal(0)
                    val key = literal(1)
                    if (section == null || key == null) { unsupported++; break }
                    val value = values[section to key] ?: continue
                    if (call !in value.nextDFG) {
                        val edge = Dataflow(value, call, FullDataflowGranularity, false)
                        edge.labels = setOf("code-reason:python-configparser-key")
                        value.nextDFGEdges.add(edge)
                        added++
                    }
                }
                "remove_option" -> {
                    val section = literal(0)
                    val key = literal(1)
                    if (section == null || key == null) { unsupported++; break }
                    values.remove(section to key)
                }
                "remove_section" -> {
                    val section = literal(0)
                    if (section == null) { unsupported++; break }
                    values.keys.removeAll { it.first == section }
                }
                "clear" -> values.clear()
                else -> { unsupported++; break }
            }
        }
    }
    return PythonConfigParserSummaryStats(added, unsupported)
}
