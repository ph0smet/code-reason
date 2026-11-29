package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.evaluation.ValueEvaluator
import de.fraunhofer.aisec.cpg.graph.AccessValues
import de.fraunhofer.aisec.cpg.graph.AstNode
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Conditional
import de.fraunhofer.aisec.cpg.graph.expressions.Expression
import de.fraunhofer.aisec.cpg.graph.expressions.IfElse
import de.fraunhofer.aisec.cpg.graph.expressions.Literal
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.nodes

/** Rejects a path only when its branch arm is excluded by a provably local constant condition. */
internal class ConstantBranchFilter(result: TranslationResult) {
    private val writes = result.nodes.filterIsInstance<Reference>()
        .filter { it.access != AccessValues.READ && it.refersTo != null }
        .groupBy { it.refersTo }
    private val cachedConditions = mutableMapOf<AstNode, Boolean?>()

    fun isInfeasible(path: List<Node>): Boolean = path.any { node ->
        generateSequence(node.astParent) { it.astParent }
            .filter { it is Conditional || it is IfElse }
            .any { branch ->
                val condition = when (branch) {
                    is Conditional -> branch.condition
                    is IfElse -> branch.condition ?: return@any false
                    else -> return@any false
                }
                val truth = conditionValue(branch, condition) ?: return@any false
                val excludedArm = when (branch) {
                    is Conditional -> if (truth) branch.elseExpression else branch.thenExpression
                    is IfElse -> if (truth) branch.elseStatement else branch.thenStatement
                    else -> null
                }
                excludedArm != null && generateSequence(node as Node?) { it.astParent }
                    .any { it === excludedArm }
            }
    }

    private fun conditionValue(branch: AstNode, condition: Expression): Boolean? {
        if (branch in cachedConditions) return cachedConditions[branch]
        val value = if (isPureLocalConstant(branch, condition))
            runCatching { ValueEvaluator().evaluate(condition) as? Boolean }.getOrNull()
        else null
        cachedConditions[branch] = value
        return value
    }

    private fun isPureLocalConstant(branch: AstNode, condition: Expression): Boolean {
        val owner = enclosingFunction(branch) ?: return false
        val branchLine = generateSequence(branch as Node?) { it.astParent }
            .mapNotNull { it.location?.region?.startLine }.firstOrNull() ?: return false
        val seen = mutableSetOf<AstNode>()
        val queue = ArrayDeque<AstNode>()
        queue.add(condition)
        while (queue.isNotEmpty()) {
            val node = queue.removeFirst()
            if (!seen.add(node)) continue
            if (seen.size > 100 || node is Call) return false
            if (node is Reference) {
                val variable = node.refersTo as? Variable ?: return false
                if (enclosingFunction(variable) != owner || variable.initializer !is Literal<*>) return false
                if (writes[variable].orEmpty().any { write ->
                        write.location?.region?.startLine?.let { it <= branchLine } != false
                    }) return false
            }
            node.astChildren.forEach(queue::add)
        }
        return true
    }
}
