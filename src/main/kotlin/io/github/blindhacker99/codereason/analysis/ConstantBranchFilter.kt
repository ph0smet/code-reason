package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.evaluation.ValueEvaluator
import de.fraunhofer.aisec.cpg.graph.AccessValues
import de.fraunhofer.aisec.cpg.graph.AstNode
import de.fraunhofer.aisec.cpg.graph.Node
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.edges.flows.FullDataflowGranularity
import de.fraunhofer.aisec.cpg.graph.expressions.Assign
import de.fraunhofer.aisec.cpg.graph.expressions.BinaryOperator
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.Block
import de.fraunhofer.aisec.cpg.graph.expressions.Break
import de.fraunhofer.aisec.cpg.graph.expressions.Case
import de.fraunhofer.aisec.cpg.graph.expressions.Conditional
import de.fraunhofer.aisec.cpg.graph.expressions.Default
import de.fraunhofer.aisec.cpg.graph.expressions.Expression
import de.fraunhofer.aisec.cpg.graph.expressions.IfElse
import de.fraunhofer.aisec.cpg.graph.expressions.Literal
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.expressions.Switch
import de.fraunhofer.aisec.cpg.graph.expressions.ShortCircuitOperator
import de.fraunhofer.aisec.cpg.graph.expressions.Subscription
import de.fraunhofer.aisec.cpg.graph.nodes

/** Rejects a path only when its branch arm is excluded by a provably local constant condition. */
internal class ConstantBranchFilter(result: TranslationResult) {
    private val references = result.nodes.filterIsInstance<Reference>()
    private val switches = result.nodes.filterIsInstance<Switch>()
    private val writes = references
        .filter { it.access != AccessValues.READ && it.refersTo != null }
        .groupBy { it.refersTo }
    private val cachedConditions = mutableMapOf<AstNode, Boolean?>()
    private data class SelectedSwitchRange(val body: Block, val statements: List<AstNode>, val range: IntRange)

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
            } || generateSequence(node.astParent) { it.astParent }
                .filterIsInstance<Switch>().any { switch -> excludedSwitchStatement(switch, node) }
    }

    private fun excludedSwitchStatement(switch: Switch, node: Node): Boolean {
        val selected = selectedSwitchRange(switch) ?: return false
        val body = selected.body
        val directChild = generateSequence(node as Node?) { it.astParent }
            .firstOrNull { it.astParent === body } ?: return false
        val position = selected.statements.indexOfFirst { it === directChild }
        return position >= 0 && position !in selected.range
    }

    private fun selectedSwitchRange(switch: Switch): SelectedSwitchRange? {
        val body = switch.statement as? Block ?: return null
        val selector = switch.selector ?: return null
        val value = localConstantValue(selector, switch) ?: return null
        val statements = body.astChildren.toList()
        if (statements.size > 100 || statements.any { it is Case && caseMatches(it.caseExpression, value, selector) == null }) return null
        val chosen = statements.indexOfFirst { it is Case && caseMatches(it.caseExpression, value, selector) == true }
            .takeIf { it >= 0 } ?: statements.indexOfFirst { it is Default }
        if (chosen < 0) return null
        val firstBreak = (chosen + 1 until statements.size).firstOrNull { statements[it] is Break }
            ?: statements.size - 1
        return SelectedSwitchRange(body, statements, chosen..firstBreak)
    }

    /** Python match literals use equality nodes with a synthetic selector reference. */
    private fun caseMatches(expression: Expression?, value: Any, selector: Expression): Boolean? = when (expression) {
        is Literal<*> -> expression.value == value
        is ShortCircuitOperator -> if (expression.operatorCode == "or") {
            val left = caseMatches(expression.lhs, value, selector)
            val right = caseMatches(expression.rhs, value, selector)
            if (left == null || right == null) null else left || right
        } else null
        is BinaryOperator -> if (expression.operatorCode == "==" &&
            (selector as? Reference)?.refersTo != null &&
            (expression.lhs as? Reference)?.refersTo === (selector as? Reference)?.refersTo &&
            (expression.lhs as? Reference)?.code == null)
            (expression.rhs as? Literal<*>)?.value == value else null
        else -> null
    }

    /** Connects the selected arm's direct assignment to later reads when CPG omits that DFG arm. */
    fun addFeasibleSwitchSummaries(): JavaConstantSwitchSummaryStats {
        val (added, skipped) = summarizeSelectedSwitches(".java", "code-reason:java-constant-switch-assignment")
        return JavaConstantSwitchSummaryStats(added, skipped)
    }

    fun addFeasiblePythonMatchSummaries(): PythonLiteralMatchSummaryStats {
        val (added, skipped) = summarizeSelectedSwitches(".py", "code-reason:python-literal-match-assignment")
        return PythonLiteralMatchSummaryStats(added, skipped)
    }

    private fun summarizeSelectedSwitches(extension: String, label: String): Pair<Int, Int> {
        var added = 0
        var skipped = 0
        for (switch in switches) {
            if (switch.location?.artifactLocation?.sourcePath?.endsWith(extension) != true) continue
            val selected = selectedSwitchRange(switch) ?: continue
            val arm = selected.statements.slice(selected.range)
            if (arm.lastOrNull() !is Break) continue
            val statements = arm.filterNot { it is Case || it is Default || it is Break }
            val assignment = statements.singleOrNull() as? Assign ?: continue
            if (!assignment.isSimpleAssignment) continue
            val lhs = assignment.lhs.singleOrNull() as? Reference ?: continue
            val rhs = assignment.rhs.singleOrNull() ?: continue
            if (rhs is Literal<*>) continue
            val declaration = lhs.refersTo ?: continue
            val endLine = switch.location?.region?.endLine ?: continue
            val owner = enclosingFunction(switch) ?: continue
            val file = switch.location?.artifactLocation?.sourcePath
            val later = references.asSequence().filter { read ->
                read.refersTo === declaration && read.location?.artifactLocation?.sourcePath == file &&
                    read.location?.region?.startLine?.let { it > endLine } == true &&
                    enclosingFunction(read) === owner
            }.sortedBy { it.location?.region?.startLine }.take(101).toList()
            if (later.size > 100) { skipped++; continue }
            val firstWrite = later.firstOrNull { it.access != AccessValues.READ }?.location?.region?.startLine
                ?: Int.MAX_VALUE
            for (read in later) {
                if (read.access != AccessValues.READ ||
                    read.location?.region?.startLine?.let { it >= firstWrite } != false ||
                    read in rhs.nextDFG) continue
                val edge = Dataflow(rhs, read, FullDataflowGranularity, false)
                edge.labels = setOf(label)
                rhs.nextDFGEdges.add(edge)
                added++
            }
        }
        return added to skipped
    }

    private fun localConstantValue(
        expression: Expression, branch: AstNode, seen: MutableSet<Variable> = mutableSetOf(),
    ): Any? {
        if (expression is Literal<*>) return expression.value
        if (expression is Subscription) {
            val value = expression.arrayExpression?.let { localConstantValue(it, branch, seen) } as? String
                ?: return null
            val indexValue = expression.subscriptExpression?.let { localConstantValue(it, branch, seen) } as? Number
                ?: return null
            val index = indexValue.toInt()
            if (index.toLong() != indexValue.toLong()) return null
            return value.getOrNull(index)?.toString()
        }
        val reference = expression as? Reference ?: return null
        val variable = reference.refersTo as? Variable ?: return null
        if (!seen.add(variable) || seen.size > 8) return null
        val initializer = stableLocalExpression(variable, branch) ?: return null
        if (initializer is Literal<*>) return initializer.value
        if (initializer is Subscription) return localConstantValue(initializer, branch, seen)
        val charAt = initializer as? MemberCall ?: return null
        if (charAt.name.localName != "charAt" || charAt.arguments.size != 1) return null
        val index = (charAt.arguments[0] as? Literal<*>)?.value as? Int ?: return null
        val string = (charAt.base as? Reference)?.let { localConstantValue(it, branch, seen) } as? String ?: return null
        return string.getOrNull(index)
    }

    private fun stableLocalExpression(variable: Variable, branch: AstNode): Expression? {
        val owner = enclosingFunction(branch) ?: return null
        if (enclosingFunction(variable) !== owner) return null
        val anchor = generateSequence(branch as Node?) { it.astParent }
            .firstOrNull { it.location?.region?.startLine != null && it.location?.artifactLocation?.sourcePath != null }
            ?: return null
        val line = anchor.location?.region?.startLine ?: return null
        val file = anchor.location?.artifactLocation?.sourcePath ?: return null
        if (variable.location?.artifactLocation?.sourcePath != file) return null
        val priorWrites = writes[variable].orEmpty().filter { write ->
            val at = write.location?.region?.startLine ?: return null
            write.location?.artifactLocation?.sourcePath == file && at <= line
        }
        variable.initializer?.let { initializer ->
            if (priorWrites.isEmpty()) return initializer
            return null
        }
        val write = priorWrites.singleOrNull() ?: return null
        val at = write.location?.region?.startLine ?: return null
        if (at >= line || nearestBlock(write) !== nearestBlock(branch)) return null
        val assignment = write.astParent as? Assign ?: return null
        if (!assignment.isSimpleAssignment || assignment.lhs.singleOrNull() !== write) return null
        return assignment.rhs.singleOrNull()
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
        if (enclosingFunction(branch) == null) return false
        val seen = mutableSetOf<AstNode>()
        val queue = ArrayDeque<AstNode>()
        queue.add(condition)
        while (queue.isNotEmpty()) {
            val node = queue.removeFirst()
            if (!seen.add(node)) continue
            if (seen.size > 100 || node is Call) return false
            if (node is Reference) {
                if (localConstantValue(node, branch) == null) return false
            }
            node.astChildren.forEach(queue::add)
        }
        return true
    }
}

data class JavaConstantSwitchSummaryStats(val edgesAdded: Int, val switchesSkippedByBudget: Int)
data class PythonLiteralMatchSummaryStats(val edgesAdded: Int, val switchesSkippedByBudget: Int)
