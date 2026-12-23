package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.declarations.Field
import de.fraunhofer.aisec.cpg.graph.declarations.Method
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import de.fraunhofer.aisec.cpg.graph.expressions.MemberCall
import de.fraunhofer.aisec.cpg.graph.expressions.Reference
import de.fraunhofer.aisec.cpg.graph.records
import de.fraunhofer.aisec.cpg.graph.types.ObjectType
import de.fraunhofer.aisec.cpg.graph.types.ParameterizedType

internal const val JAVA_GENERIC_FINAL_METHOD = "java_generic_final_method"

/**
 * CPG can infer a separate record/method for a parameterized field receiver
 * (e.g. pkg.Adapter<K>) even with the actual record in the project (pkg.Adapter).
 * For navigation only, recover a source-anchored edge in this narrow monomorphic
 * case. Do not edit CPG invokes or infer argument/return data-flow edges.
 */
internal fun javaGenericFinalNavigation(result: TranslationResult): Map<Call, Method> {
    val typeManager = result.ctx.typeManager
    val owners = result.records.filter {
        !it.isInferred && it.location?.artifactLocation?.sourcePath?.endsWith(".java") == true
    }.groupBy { it.name.toString() }

    return buildMap {
        for (call in result.calls.filterIsInstance<MemberCall>()) {
            if (call.isStatic || call.location?.artifactLocation?.sourcePath?.endsWith(".java") != true) continue
            val inferred = call.invokes.singleOrNull() as? Method ?: continue
            if (!inferred.isInferred) continue
            val field = (call.base as? Reference)?.refersTo as? Field ?: continue
            if (field.isInferred || field.location?.artifactLocation?.sourcePath?.endsWith(".java") != true) continue
            val receiver = field.type as? ObjectType ?: continue
            val typeArgument = receiver.generics.singleOrNull() ?: continue
            val argumentType = call.arguments.singleOrNull()?.type ?: continue
            if (typeArgument != argumentType) continue

            val receiverName = receiver.name.toString()
            val prefix = receiverName.substringBefore('<')
            if (!receiver.name.isQualified() || prefix == receiverName || !receiverName.endsWith('>')) continue
            val phantomOwner = receiver.recordDeclaration ?: continue
            if (!phantomOwner.isInferred || phantomOwner.name.toString() != receiverName ||
                inferred.recordDeclaration !== phantomOwner) continue

            val owner = owners[prefix]?.singleOrNull() ?: continue
            // No hierarchy search or overload selection; retain unknown for both.
            if (owner.superTypes.any { it.name.toString() != "java.lang.Object" }) continue
            val target = owner.methods.filter { it.name.localName == call.name.localName && !it.isInferred }
                .singleOrNull() ?: continue
            if (target.isStatic || target.body == null || !target.modifiers.containsAll(listOf("public", "final"))) continue
            if (target.location?.artifactLocation?.sourcePath?.endsWith(".java") != true) continue
            val parameter = target.parameters.singleOrNull() ?: continue
            if (parameter.isVariadic) continue
            val declaredType = parameter.type as? ParameterizedType ?: continue
            if (typeManager.getTypeParameter(owner, declaredType.name.localName) !== declaredType) continue

            put(call, target)
        }
    }
}
