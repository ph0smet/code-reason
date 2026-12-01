package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationManager
import de.fraunhofer.aisec.cpg.graph.edges.flows.Dataflow
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.expressions.Call
import java.io.File
import kotlinx.serialization.Serializable

@Serializable
data class SemanticModelDefinition(
    val id: String,
    val version: String,
    val library: String,
    val scope: String,
)

@Serializable
data class SemanticModelReference(
    val id: String,
    val version: String,
    val libraryVersion: String?,
)

/** These versions identify the model implementation, independently of dependency versions. */
val semanticModelDefinitions: List<SemanticModelDefinition> = listOf(
    SemanticModelDefinition("java-concrete-dispatch-refinement", "1", "Java source semantics", "Suppress a generic interface argument/result shortcut only when all CPG call candidates are concrete bodies or their overridden declarations. Unseen implementations remain outside the graph scope."),
    SemanticModelDefinition("python-list-append", "2", "Python list", "Same function, direct append to later uses; stops at direct mutations/reassignment or direct alias escape. Standard-list semantics assumed; hidden aliases/custom containers not proven."),
    SemanticModelDefinition("python-local-list-index", "2", "Python list", "Initially empty local list, literal indices, one lexical block, at most 100 operations; stops at direct alias/escape/reassignment/unsupported mutation."),
    SemanticModelDefinition("python-foreach-element", "1", "Python iterable", "Same resolved loop variable, loop body before overwrite, at most 100 uses; iterable element may-flow, not execution feasibility."),
    SemanticModelDefinition("java-local-list-index", "2", "Java collections", "Local empty ArrayList/LinkedList with standard semantics, literal index, one block, at most 100 operations; stops at direct alias/escape/reassignment/unsupported mutation."),
    SemanticModelDefinition("java-local-map-key", "1", "Java collections", "Local empty standard map, literal keys and direct operations, at most 100 operations; aliases/custom maps not proven."),
    SemanticModelDefinition("java-content-conversion", "1", "Java String/URLDecoder/Commons Codec", "Exact supported content operations; may content-dependence only, not equality, successful decoding or sanitization."),
    SemanticModelDefinition("java-stringbuilder-content", "1", "Java StringBuilder", "Local direct operations, at most 100, stops on escape/reassignment/unsupported mutation; bounded suffix replacement only."),
    SemanticModelDefinition("java-servlet-parameter-map-value", "1", "Java Servlet request", "Direct local getParameterMap/get, at most 100 operations, stops at reassignment/unsupported mutation; assumes Servlet API semantics."),
    SemanticModelDefinition("java-processbuilder-list-element", "1", "Java ProcessBuilder/collections", "Initially empty local standard list, direct additions before ProcessBuilder constructor; at most 100 operations, no destructive/unsupported mutation."),
    SemanticModelDefinition("java-constant-switch-assignment", "1", "Java source semantics", "Local literal string/char selector, one selected assignment and break; at most 100 reads before overwrite. Not general path feasibility."),
    SemanticModelDefinition("python-literal-match-assignment", "1", "Python source semantics", "Same-block local literal selector and literal equality/or arms, one assignment; at most 100 reads before overwrite. Not general pattern matching."),
    SemanticModelDefinition("python-configparser-key", "1", "Python ConfigParser", "Direct local parser, literal section/key, at most 100 operations; stops at reassignment/unsupported calls. Standard ConfigParser semantics assumed."),
    SemanticModelDefinition("werkzeug-password-hash-content", "1", "Werkzeug", "Installed Werkzeug 3.1.9 security.generate_password_hash body; password may influence returned hash if the call succeeds. Not a general sanitizer or escaping model."),
)

private val definitionsById = semanticModelDefinitions.associateBy { it.id }
private val cpgModelVersion: String by lazy {
    File(TranslationManager::class.java.protectionDomain.codeSource.location.toURI()).name
        .removePrefix("cpg-core-").removeSuffix(".jar")
}

fun modelsForEdge(edge: Dataflow): List<SemanticModelReference> {
    val versions = edge.labels.filter { it.startsWith("code-reason:library-version:") }
        .associate { it.removePrefix("code-reason:library-version:").split(':', limit = 2).let { parts -> parts[0] to parts.getOrElse(1) { "unknown" } } }
    val custom = edge.labels.mapNotNull { label -> definitionsById[label.removePrefix("code-reason:")] }
        .map { SemanticModelReference(it.id, it.version, versions[it.library.lowercase()]) }.distinct()
    if (custom.isNotEmpty()) return custom
    val call = edge.end as? Call
    return when {
        edge.functionSummary -> listOf(SemanticModelReference("cpg-function-summary", cpgModelVersion, null))
        listOf(edge.start, edge.end).any { it is Function && !it.isInferred && it.body == null } ||
            (call != null && edge.start in call.arguments && hasDeclaredBodylessTarget(call)) ->
            listOf(SemanticModelReference("cpg-declared-bodyless-propagation", cpgModelVersion, null))
        edge.start.isInferred || edge.end.isInferred ||
            (call != null && (call.invokes.isEmpty() || call.invokes.all { it.isInferred })) ->
            listOf(SemanticModelReference("cpg-opaque-call-propagation", cpgModelVersion, null))
        else -> emptyList()
    }
}

fun semanticModelCatalog(): List<SemanticModelDefinition> = semanticModelDefinitions + listOf(
    SemanticModelDefinition("cpg-function-summary", cpgModelVersion, "CPG", "CPG-supplied function-summary edges; inspect call gaps and assumptions. Not a validated runtime library contract."),
    SemanticModelDefinition("cpg-declared-bodyless-propagation", cpgModelVersion, "CPG", "Propagation through a source declaration without a body, including abstract/interface methods. Possible dependence, not a resolved concrete implementation."),
    SemanticModelDefinition("cpg-opaque-call-propagation", cpgModelVersion, "CPG", "Inferred bodies or opaque call argument/result propagation. Possible dependence in the graph, not a proven library implementation."),
)
