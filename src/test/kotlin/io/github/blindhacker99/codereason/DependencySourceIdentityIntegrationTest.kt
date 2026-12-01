package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.graph.functions
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import io.github.blindhacker99.codereason.tools.*
import java.io.File
import java.nio.file.Files
import kotlin.test.*

class DependencySourceIdentityIntegrationTest {
    @Test
    fun `same-named source files retain distinct anchors and full-path selection`() {
        val root = Files.createTempDirectory("code-reason-source-identity").toFile()
        try {
            val sources = listOf("app", "vendor").map { directory ->
                File(root, "$directory/shared.py").apply { parentFile.mkdirs(); writeText("def echo(value):\n    return value\n") }
            }
            val analysis = analyzeProjectSources(sources, root)
            try {
                val parameters = analysis.result.functions.filter { it.name.localName == "echo" }.map { it.parameters.single() }
                assertEquals(2, parameters.size)
                val anchors = parameters.map { assertNotNull(sourceAnchorId(it)) }
                assertEquals(2, anchors.distinct().size)
                for ((index, parameter) in parameters.withIndex()) {
                    assertEquals(parameter, resolveDataflowSelector(analysis.result,
                        DataflowSelector(sourceAnchorId = anchors[index]), "source").node)
                }
                for (source in sources) {
                    val selection = resolveDataflowSelector(analysis.result, DataflowSelector(
                        file = source.absolutePath, line = 1, functionName = "echo", parameterName = "value"), "source")
                    assertNotNull(selection.node)
                    assertNull(selection.issue)
                }
                assertEquals("ambiguous", resolveDataflowSelector(analysis.result, DataflowSelector(
                    file = "shared.py", line = 1, functionName = "echo", parameterName = "value"), "source").issue?.status)
            } finally { analysis.context.executedFrontends.forEach { it.cleanup() } }
        } finally { root.deleteRecursively() }
    }

    @Test
    fun `project source collection excludes its configured environment`() {
        val root = Files.createTempDirectory("code-reason-source-selection").toFile()
        try {
            val source = File(root, "app.py").apply { writeText("import helper\n") }
            val environment = File(root, "packages").apply { mkdirs() }
            File(environment, "helper.py").writeText("def handle(): pass\n")
            File(root, ".venv/lib/python3.12/site-packages/hidden.py").apply { parentFile.mkdirs(); writeText("pass\n") }
            assertEquals(listOf(source), collectAnalyzableFiles(root, listOf("python"), environment.canonicalFile))
        } finally { root.deleteRecursively() }
    }
}
