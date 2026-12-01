import de.fraunhofer.aisec.cpg.*
import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.edges.flows.ContextSensitiveDataflow
import de.fraunhofer.aisec.cpg.query.May
import de.fraunhofer.aisec.cpg.query.QueryTree
import de.fraunhofer.aisec.cpg.query.dataFlow
import java.io.File
import java.security.MessageDigest
import kotlinx.serialization.json.*
import kotlinx.serialization.encodeToString

// This program deliberately has no dependency on code-reason or its graph summaries/filters.
private fun owner(node: Node) = generateSequence(node.astParent) { it.astParent }
    .filterIsInstance<Function>().firstOrNull()

private fun nodeJson(node: Node) = buildJsonObject {
    put("type", node::class.simpleName)
    put("name", node.name.toString())
    put("owner", owner(node)?.name?.toString())
    put("inferred", node.isInferred)
    put("code", node.code)
    put("file", node.location?.artifactLocation?.fileName)
    node.location?.region?.startLine?.let { put("line", it) }
}

private fun firstExtractedPath(tree: QueryTree<Boolean>): List<Node> {
    if (!tree.value) return emptyList()
    for (child in tree.children) if (child.value == true) {
        for (path in child.children) {
            val value = path.value
            if (value is List<*>) {
                val nodes = value.filterIsInstance<Node>()
                if (nodes.isNotEmpty()) return nodes
            }
        }
    }
    return emptyList()
}

private fun rawPath(source: Node, target: Node): List<Node> {
    val queue = ArrayDeque<Node>()
    queue.add(source)
    val parents = linkedMapOf<Node, Node?>(source to null)
    while (queue.isNotEmpty() && parents.size < 10_000) {
        val current = queue.removeFirst()
        for (next in current.nextDFG) if (next !in parents) {
            parents[next] = current
            queue.add(next)
        }
    }
    require(queue.isEmpty()) { "Raw reproduction exceeded its 10000-node budget" }
    return if (target in parents) generateSequence(target) { parents[it] }.toList().asReversed() else emptyList()
}

private fun sha256(file: File): String = MessageDigest.getInstance("SHA-256")
    .digest(file.readBytes()).joinToString("") { "%02x".format(it.toInt() and 0xff) }

fun main() {
    val root = File(System.getenv("CPG_REPRO_ROOT"))
    val requestedOutput = File(System.getenv("CPG_REPRO_OUTPUT"))
    val output = if (requestedOutput.isAbsolute) requestedOutput else File(root, requestedOutput.path)
    val cases = mutableListOf<JsonObject>()
    for (fileName in listOf("Returns.java", "returns.py")) {
        val file = File(root, "fixtures/$fileName")
        val config = TranslationConfiguration.builder()
            .optionalLanguage("de.fraunhofer.aisec.cpg.frontends.java.JavaLanguage")
            .optionalLanguage("de.fraunhofer.aisec.cpg.frontends.python.PythonLanguage")
            .topLevel(root).sourceLocations(listOf(file)).useParallelFrontends(false).defaultPasses()
            .inferenceConfiguration(InferenceConfiguration.builder().inferRecords(true).build()).build()
        val context = TranslationContext(config)
        val started = System.nanoTime()
        val result = TranslationManager.builder().config(config).build().analyze(context).get()
        val analysisMs = (System.nanoTime() - started) / 1_000_000.0
        try {
            for (scenario in listOf("tainted", "repeated")) {
                val source = result.functions.single { it.name.localName == scenario }.parameters.single()
                val local = result.calls.filter { it.name.localName == "decode" && owner(it)?.name?.localName == scenario }
                    .minBy { it.location!!.region.startLine }
                val independent = result.calls.filter { it.name.localName == "decode" &&
                    owner(it)?.name?.localName == if (scenario == "repeated") "repeated" else "clean" }
                    .maxBy { it.location!!.region.startLine }
                for (target in listOf(local, independent)) {
                    val raw = rawPath(source, target)
                    val queryStarted = System.nanoTime()
                    val query = dataFlow(startNode = source, direction = Forward(GraphToFollow.DFG),
                        type = May, scope = Interprocedural(), predicate = { it == target })
                    val queryMs = (System.nanoTime() - queryStarted) / 1_000_000.0
                    val extracted = firstExtractedPath(query)
                    val faithful = extracted.firstOrNull() === source && extracted.lastOrNull() === target &&
                        extracted.zipWithNext().all { (a, b) -> b in a.nextDFG }
                    check(raw.isNotEmpty()) { "Expected the raw shared-inferred path: $fileName/$scenario" }
                    check(query.value == (target === local)) { "Unexpected CPG query result: $fileName/$scenario" }
                    check(!query.value || faithful) { "Query witness extraction failed: $fileName/$scenario" }
                    cases.add(buildJsonObject {
                        put("fixture", fileName); put("fixtureSha256", sha256(file)); put("scenario", scenario)
                        put("source", nodeJson(source)); put("target", nodeJson(target))
                        put("analysisMs", analysisMs); put("queryMs", queryMs)
                        put("expectedQueryReachable", target === local)
                        put("rawReachable", raw.isNotEmpty()); put("defaultQueryReachable", query.value)
                        put("queryWitnessFaithful", faithful)
                        put("rawPath", JsonArray(raw.map(::nodeJson)))
                        put("extractedQueryPath", JsonArray(extracted.map(::nodeJson)))
                        put("rawEdges", buildJsonArray {
                            raw.zipWithNext().forEach { (a, b) -> a.nextDFGEdges.filter { it.end === b }.forEach { edge ->
                                add(buildJsonObject {
                                    put("from", nodeJson(a)); put("to", nodeJson(b)); put("type", edge::class.simpleName)
                                    put("contexts", buildJsonArray {
                                        (edge as? ContextSensitiveDataflow)?.callingContexts?.forEach { calling ->
                                            add(buildJsonObject {
                                                put("direction", calling::class.simpleName)
                                                put("calls", JsonArray(calling.calls.map(::nodeJson)))
                                            })
                                        }
                                    })
                                })
                            } }
                        })
                    })
                }
            }
        } finally { context.executedFrontends.forEach { it.cleanup() } }
    }
    val jar = File(TranslationManager::class.java.protectionDomain.codeSource.location.toURI())
    val report = buildJsonObject {
        put("schemaVersion", 1); put("cpgVersion", System.getenv("CPG_REPRO_VERSION"))
        put("cpgCoreArtifact", jar.name); put("cpgCoreSha256", sha256(jar))
        put("javaVersion", System.getProperty("java.version")); put("cases", JsonArray(cases))
    }
    output.parentFile.mkdirs()
    output.writeText(Json { prettyPrint = true }.encodeToString(report) + "\n")
    println("CPG-only reproduction: ${output.canonicalPath} (${output.length()} bytes)")
}
