package io.github.blindhacker99.codereason.tools

import io.github.blindhacker99.codereason.analysis.sourcePath

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.functions
import de.fraunhofer.aisec.cpg.graph.nodes
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import kotlinx.serialization.Serializable

/** One value in the current CPG. File and line locate a node, function declaration, or call site. */
@Serializable
data class DataflowSelector(
    val nodeId: String? = null,
    val sourceAnchorId: String? = null,
    val file: String? = null,
    val line: Int? = null,
    val functionName: String? = null,
    val functionId: String? = null,
    val parameterName: String? = null,
    val parameterIndex: Int? = null,
    val callName: String? = null,
    val callId: String? = null,
    val argumentIndex: Int? = null,
)

@Serializable
data class DataflowSelectionCandidate(
    val nodeId: String,
    val sourceAnchorId: String?,
    val kind: String,
    val name: String?,
    val code: String?,
    val file: String?,
    val line: Int?,
    val position: Int? = null,
    val parameterCount: Int? = null,
    val argumentCount: Int? = null,
    val dfgNextCount: Int,
    val dfgPrevCount: Int,
)

@Serializable
data class DataflowSelectionIssue(
    val status: String,
    val endpoint: String,
    val message: String,
    val selector: DataflowSelector,
    val totalCandidates: Int,
    val candidates: List<DataflowSelectionCandidate>,
    val truncated: Boolean,
)

internal data class DataflowSelection(val node: Node?, val issue: DataflowSelectionIssue?)

/** Resolves a value or returns bounded, structured candidates; never silently chooses one match. */
internal fun resolveDataflowSelector(
    result: TranslationResult,
    selector: DataflowSelector,
    endpoint: String,
): DataflowSelection {
    fun issue(status: String, message: String, candidates: List<DataflowSelectionCandidate> = emptyList()): DataflowSelection =
        DataflowSelection(null, DataflowSelectionIssue(
            status = status,
            endpoint = endpoint,
            message = message,
            selector = selector,
            totalCandidates = candidates.size,
            candidates = candidates.take(30),
            truncated = candidates.size > 30,
        ))

    fun choose(nodes: List<Node>, kind: String): DataflowSelection {
        if (nodes.isEmpty()) return issue("not_found", "No matching $kind found in the current analysis")
        if (nodes.size > 1) return issue("ambiguous", "${nodes.size} matching $kind nodes; select a nodeId", nodes.map { candidate(it, kind) })
        return DataflowSelection(nodes.single(), null)
    }

    if (selector.sourceAnchorId != null) {
        if (selector.sourceAnchorId.isBlank() || selector.copy(sourceAnchorId = null) != DataflowSelector()) {
            return issue("invalid", "Use a nonblank sourceAnchorId by itself")
        }
        return choose(result.nodes.filter { sourceAnchorId(it) == selector.sourceAnchorId }, "node")
    }

    val wantsParameter = selector.parameterName != null || selector.parameterIndex != null
    val wantsArgument = selector.argumentIndex != null
    if (wantsParameter && wantsArgument) return issue("invalid", "Select either a function parameter or a call argument")
    if (selector.line != null && selector.line < 1) return issue("invalid", "line must be positive")
    if ((selector.file == null) != (selector.line == null)) return issue("invalid", "Provide both file and line, or neither")

    if (wantsParameter) {
        if (selector.nodeId != null || selector.callName != null || selector.callId != null) {
            return issue("invalid", "Parameter selectors cannot contain node or call fields")
        }
        if (selector.parameterIndex != null && selector.parameterIndex < 0) return issue("invalid", "parameterIndex is zero-based and must be nonnegative")
        if (selector.functionName == null && selector.functionId == null && selector.file == null) {
            return issue("invalid", "Select a function by functionName, functionId, or file+line")
        }
        val functions = result.functions.filter { function ->
            (selector.functionId == null || function.id.toString() == selector.functionId) &&
                (selector.functionName == null || function.name.toString() == selector.functionName ||
                    function.name.localName == selector.functionName) &&
                matchesLocation(function, selector.file, selector.line)
        }.sortedWith(compareBy({ it.location?.artifactLocation?.sourcePath ?: "" }, { it.location?.region?.startLine ?: 0 }, { it.name.toString() }))
        if (functions.isEmpty()) return issue("not_found", "No matching function found in the current analysis")
        if (functions.size > 1) return issue("ambiguous", "${functions.size} matching functions; add file+line or functionId",
            functions.map { candidate(it, "function", parameterCount = it.parameters.size) })
        val function = functions.single()
        val parameters = function.parameters.withIndex().filter { (index, param) ->
            (selector.parameterIndex == null || index == selector.parameterIndex) &&
                (selector.parameterName == null || param.name.localName == selector.parameterName)
        }
        if (parameters.isEmpty()) return issue("not_found", "Parameter not found in ${function.name}",
            function.parameters.mapIndexed { index, param -> candidate(param, "parameter", index) })
        if (parameters.size > 1) return issue("ambiguous", "Multiple parameters matched; add parameterIndex",
            parameters.map { candidate(it.value, "parameter", it.index) })
        return DataflowSelection(parameters.single().value, null)
    }

    if (wantsArgument) {
        if (selector.nodeId != null || selector.functionName != null || selector.functionId != null) {
            return issue("invalid", "Call argument selectors cannot contain node or function fields")
        }
        if (selector.argumentIndex < 0) return issue("invalid", "argumentIndex is zero-based and must be nonnegative")
        if (selector.callName == null && selector.callId == null && selector.file == null) {
            return issue("invalid", "Select a call by callName, callId, or file+line")
        }
        val calls = result.calls.filter { call ->
            (selector.callId == null || call.id.toString() == selector.callId) &&
                (selector.callName == null || call.name.toString() == selector.callName ||
                    call.name.localName == selector.callName) &&
                matchesLocation(call, selector.file, selector.line)
        }.sortedWith(compareBy({ it.location?.artifactLocation?.sourcePath ?: "" }, { it.location?.region?.startLine ?: 0 }, { it.name.toString() }, { it.id.toString() }))
        if (calls.isEmpty()) return issue("not_found", "No matching call found in the current analysis")
        if (calls.size > 1) return issue("ambiguous", "${calls.size} matching call sites; add callId or file+line",
            calls.map { candidate(it, "call", argumentCount = it.arguments.size) })
        val call = calls.single()
        val argument = call.arguments.getOrNull(selector.argumentIndex)
            ?: return issue("not_found", "Call ${call.name} has ${call.arguments.size} arguments; argumentIndex is zero-based",
                call.arguments.mapIndexed { index, arg -> candidate(arg, "argument", index) })
        return DataflowSelection(argument, null)
    }

    if (selector.functionName != null || selector.functionId != null || selector.callName != null || selector.callId != null) {
        return issue("invalid", "Function selectors need parameterName or parameterIndex; call selectors need argumentIndex")
    }
    if (selector.nodeId != null) {
        if (selector.file != null) return issue("invalid", "Use nodeId or file+line, not both")
        return choose(result.nodes.filter { it.id.toString() == selector.nodeId }, "node")
    }
    if (selector.file == null) return issue("invalid", "Provide nodeId, file+line, a function parameter, or a call argument")
    return choose(candidateNodesAtLocation(result, selector.file, selector.line!!), "node")
}

private fun matchesLocation(node: Node, file: String?, line: Int?): Boolean =
    file == null || (node.location?.artifactLocation?.sourcePath?.endsWith(file) == true &&
        node.location?.region?.startLine == line)

private fun candidate(
    node: Node,
    kind: String,
    position: Int? = null,
    parameterCount: Int? = null,
    argumentCount: Int? = null,
): DataflowSelectionCandidate = DataflowSelectionCandidate(
    nodeId = node.id.toString(),
    sourceAnchorId = sourceAnchorId(node),
    kind = kind,
    name = when (node) {
        is Function -> node.name.toString()
        is Call -> node.name.toString()
        else -> null
    },
    code = node.code?.take(160),
    file = node.location?.artifactLocation?.sourcePath,
    line = node.location?.region?.startLine,
    position = position,
    parameterCount = parameterCount,
    argumentCount = argumentCount,
    dfgNextCount = node.nextDFG.size,
    dfgPrevCount = node.prevDFG.size,
)
