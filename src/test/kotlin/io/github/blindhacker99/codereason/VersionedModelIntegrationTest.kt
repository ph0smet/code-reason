package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.*
import io.github.blindhacker99.codereason.analysis.*
import java.io.File
import java.nio.file.Files
import kotlin.test.*

class VersionedModelIntegrationTest {
    @Test
    fun `bounded collection witnesses expose the actual summary revision`() {
        val file = File(javaClass.classLoader.getResource("fixtures/python/list_append_summary.py")!!.toURI())
        val analysis = analyzeProjectSources(listOf(file), file.parentFile)
        try {
            val modeled = analysis.result.nodes.flatMap { it.nextDFGEdges }.filter { edge ->
                "code-reason:python-list-append" in edge.labels
            }
            assertTrue(modeled.isNotEmpty())
            val edge = modeled.first()
            val walk = traverseDataflow(edge.start, "forward", 1000, analysis.result, edge.end)
            assertEquals("witnessed_path", walk.assessment?.outcome)
            assertTrue(walk.assessment!!.modelsUsed.any { it.id == "python-list-append" && it.version == "1" })
            assertTrue(walk.witnessEdges.flatMap(::modelsForEdge).any { it.id == "python-list-append" })
        } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
    }
    @Test
    fun `library model checks installed version and callee identity with named aliases`() {
        val root = Files.createTempDirectory("code-reason-model-version").toFile()
        try {
            val vendor = File(root, "vendor").apply { mkdirs() }
            val module = File(vendor, "werkzeug/security.py").apply {
                parentFile.mkdirs()
                File(parentFile, "__init__.py").writeText("")
                // A minimal interface stub tests selection; the real pinned app benchmark
                // separately checks the genuine installed implementation.
                writeText("def generate_password_hash(password, method='scrypt'):\n    return native_hash(password)\n")
            }
            val metadata = File(vendor, "werkzeug-guard.dist-info/METADATA").apply { parentFile.mkdirs() }
            val app = File(root, "app.py").apply { writeText("""
                from werkzeug.security import generate_password_hash as hash_password
                def send(password):
                    return hash_password(method="scrypt", password=password)
                def generate_password_hash(password):
                    return "fixed"
                def custom(password):
                    return generate_password_hash(password)
            """.trimIndent()) }
            for (version in listOf("3.1.9", "3.2.0")) {
                metadata.writeText("Metadata-Version: 2.1\nName: Werkzeug\nVersion: $version\n\n")
                val analysis = analyzeProjectSources(listOf(app), root,
                    DependencyContextOptions(pythonEnvironment = vendor.path))
                try {
                    val application = analysis.libraryModels.single()
                    assertEquals(1, application.matchedCalls)
                    assertEquals(version, application.libraryVersion)
                    assertEquals(dependencySha256(module), application.moduleSources.single().sha256)
                    if (version == "3.1.9") {
                        assertEquals(1, application.edgesAdded)
                        val source = analysis.result.functions.single { it.name.localName == "send" }.parameters.single()
                        val target = analysis.result.calls.single { it.code?.startsWith("hash_password(") == true }
                        val answer = traverseDataflow(source, "forward", 1000, analysis.result, target).assessment!!
                        assertTrue(answer.modelsUsed.any { it.id == "werkzeug-password-hash-content" && it.libraryVersion == version })
                        val local = analysis.result.calls.single { it.code == "generate_password_hash(password)" }
                        assertTrue(local.prevDFGEdges.none { edge -> modelsForEdge(edge).any { it.id == "werkzeug-password-hash-content" } })
                    } else {
                        assertEquals(0, application.edgesAdded)
                        assertTrue(application.skipped.any { it.reason == "UNSUPPORTED_WERKZEUG_MODEL_VERSION" && File(it.file.orEmpty()).canonicalFile == app.canonicalFile })
                    }
                } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
            }
        } finally { root.deleteRecursively() }
    }

}
