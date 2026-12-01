package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.*
import de.fraunhofer.aisec.cpg.query.May
import de.fraunhofer.aisec.cpg.query.dataFlow
import io.github.blindhacker99.codereason.analysis.*
import java.io.File
import java.nio.file.Files
import kotlin.test.*

class DependencyContextIntegrationTest {
    @Test
    fun `exported Java classpath supplies actual external return types`() {
        val root = Files.createTempDirectory("code-reason-java-context").toFile()
        try {
            val source = File(root, "Use.java").apply { writeText("""
                import com.github.javaparser.ParserConfiguration;
                class Use {
                    Object level() { return new ParserConfiguration().getLanguageLevel(); }
                }
            """.trimIndent()) }
            val jar = File(Class.forName("com.github.javaparser.ParserConfiguration").protectionDomain.codeSource.location.toURI())
            val export = File(root, "classpath.txt").apply { writeText(jar.path + "\n") }
            val without = analyzeProjectSources(listOf(source), root)
            val with = analyzeProjectSources(listOf(source), root,
                DependencyContextOptions(javaClasspathFile = export.path))
            try {
                val before = without.result.calls.single { it.name.localName == "getLanguageLevel" }
                val after = with.result.calls.single { it.name.localName == "getLanguageLevel" }
                assertNotEquals("com.github.javaparser.ParserConfiguration.LanguageLevel", before.type.name.toString())
                assertEquals("com.github.javaparser.ParserConfiguration.LanguageLevel", after.type.name.toString())
                val artifact = with.dependencyContext.javaArtifacts.single()
                assertEquals(dependencySha256(jar), artifact.sha256)
                assertTrue(artifact.mavenCoordinates.any { it.startsWith("com.github.javaparser:") })
                assertEquals(dependencySha256(export), with.dependencyContext.javaClasspathExport?.sha256)
            } finally {
                without.context.executedFrontends.forEach { it.cleanup() }
                with.context.executedFrontends.forEach { it.cleanup() }
            }
        } finally { root.deleteRecursively() }
    }

    @Test
    fun `existing Python dependency source preserves identity and constant controls`() {
        val root = Files.createTempDirectory("code-reason-python-context").toFile()
        try {
            File(root, "pyproject.toml").writeText("[project]\nname = 'dependency-control'\nversion = '1.0.0'\n")
            val packages = File(root, "vendor").apply { mkdirs() }
            File(packages, "sample_sdk.py").writeText("def identity(value):\n    return value\n\ndef constant(value):\n    return 'fixed'\n")
            val metadata = File(packages, "sample_sdk-1.2.3.dist-info").apply { mkdirs() }
            File(metadata, "METADATA").writeText("Metadata-Version: 2.1\nName: sample-sdk\nVersion: 1.2.3\n\n")
            val source = File(root, "app.py").apply { writeText("""
                from sample_sdk import identity, constant
                def forward(value):
                    output = identity(value)
                    return output
                def independent(value):
                    output = constant(value)
                    return output
            """.trimIndent()) }
            val analysis = analyzeProjectSources(listOf(source), root,
                DependencyContextOptions(pythonEnvironment = packages.path))
            try {
                val result = analysis.result
                assertEquals("1.2.3", analysis.dependencyContext.pythonDistributions.single().version)
                assertEquals(listOf(packages.canonicalPath), analysis.dependencyContext.pythonIncludePaths)
                for ((function, expected) in listOf("forward" to true, "independent" to false)) {
                    val owner = result.functions.single { it.name.localName == function }
                    val start = owner.parameters.single()
                    val sink = owner.nodes.single { it.code == "output" && it.astParent?.code == "return output" }
                    val query = dataFlow(startNode = start, direction = Forward(GraphToFollow.DFG), type = May,
                        scope = Interprocedural(), predicate = { it === sink })
                    assertEquals(expected, query.value, function)
                    val walk = traverseDataflow(start, "forward", 1000, result, sink)
                    assertEquals(expected, walk.witness.isNotEmpty(), function)
                    assertTrue(result.calls.filter { it.name.localName in setOf("identity", "constant") }
                        .all { call -> call.invokes.any { !it.isInferred } })
                }
            } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
        } finally { root.deleteRecursively() }
    }
}
