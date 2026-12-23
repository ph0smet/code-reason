package io.github.blindhacker99.codereason.tools

import io.github.blindhacker99.codereason.analysis.sourcePath
import io.github.blindhacker99.codereason.analysis.NavigationInvocations
import io.github.blindhacker99.codereason.analysis.ownedCalls

import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.passes.Description
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class FindCalleesPayload(
    @Description("Function name to find callees for. Matches by simple name or fully qualified name.")
    val functionName: String? = null,
    @Description("File path (or suffix) to locate the function. Use with line.")
    val file: String? = null,
    @Description("Line number where the function is declared. Use with file.")
    val line: Int? = null,
)

@Serializable
data class CalleeInfo(
    val calleeName: String,
    val calleeFile: String?,
    val calleeLine: Int?,
    val callSiteCode: String?,
    val callSiteLine: Int?,
    val resolution: String? = null,
)

@Serializable
data class FindCalleesResult(
    val targetFunction: String,
    val targetFile: String?,
    val targetLine: Int?,
    val totalCallees: Int,
    val callees: List<CalleeInfo>,
)

fun Server.addFindCalleesTool() {
    addTool<FindCalleesPayload>(
        name = "reason_find_callees",
        description =
            "Find direct callees of a function. Useful for understanding invocation reachability. " +
                "Specify either functionName or file+line. Requires reason_analyze_project first.",
    ) { payload ->
        val result = requireAnalysisResult()

        val targetFunctions = resolveTargetFunctions(result, payload.functionName, payload.file, payload.line)

        if (targetFunctions.isEmpty()) {
            throw IllegalArgumentException(
                "No function found matching: " +
                    listOfNotNull(
                        payload.functionName?.let { "name=$it" },
                        payload.file?.let { "file=$it" },
                        payload.line?.let { "line=$it" },
                    ).joinToString(", ")
            )
        }

        val invocations = NavigationInvocations(result)
        val allResults = targetFunctions.map { targetFunc ->
            val calleeFunctions = invocations.callees(targetFunc)

            // Map each callee to its call site within the target function
            val calleeInfos = calleeFunctions.map { calleeFunc ->
                val callSite = targetFunc.ownedCalls.find { call ->
                    invocations.targets(call).any { it == calleeFunc }
                }

                CalleeInfo(
                    calleeName = calleeFunc.name.toString(),
                    calleeFile = calleeFunc.location?.artifactLocation?.sourcePath,
                    calleeLine = calleeFunc.location?.region?.startLine,
                    callSiteCode = callSite?.code?.take(100),
                    callSiteLine = callSite?.location?.region?.startLine,
                    resolution = callSite?.let(invocations::resolution),
                )
            }.sortedBy { it.callSiteLine ?: Int.MAX_VALUE }

            FindCalleesResult(
                targetFunction = targetFunc.name.toString(),
                targetFile = targetFunc.location?.artifactLocation?.sourcePath,
                targetLine = targetFunc.location?.region?.startLine,
                totalCallees = calleeInfos.size,
                callees = calleeInfos,
            )
        }

        CallToolResult(content = listOf(TextContent(Json.encodeToString(allResults))))
    }
}
