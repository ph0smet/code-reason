package io.github.blindhacker99.codereason

import de.fraunhofer.aisec.cpg.*
import de.fraunhofer.aisec.cpg.graph.*
import io.github.blindhacker99.codereason.analysis.*
import java.io.File
import kotlin.test.*

class ContextDispatchIntegrationTest {
    @Test
    fun `context field dispatch and callable parameters remain unknown in raw CPG and navigation`() {
        val root = File(javaClass.classLoader.getResource("fixtures/python/context-navigation")!!.toURI())
        val config = TranslationConfiguration.builder()
            .optionalLanguage("de.fraunhofer.aisec.cpg.frontends.python.PythonLanguage")
            .topLevel(root).sourceLocations(listOf(File(root, "dispatch.py")))
            .useParallelFrontends(false).defaultPasses()
            .inferenceConfiguration(InferenceConfiguration.builder().inferRecords(true).build()).build()
        val context = TranslationContext(config)
        val result = TranslationManager.builder().config(config).build().analyze(context).get()
        try {
            fun fn(name: String) = result.functions.single { !it.isInferred && it.body != null && it.name.toString().endsWith(name) }
            val origin = fn("Group.invoke")
            val command = fn("Command.invoke")
            val alternate = fn("Alternate.invoke")
            val call = result.calls.single { it.code == "sub_ctx.command.invoke(sub_ctx, value)" }
            val raw = call.invokes.toList()
            assertFalse(command in raw, "Upstream now resolves this edge: reassess the documented limitation")
            val nav = CallGraphNavigator(result)
            for (target in listOf(command, alternate, fn("format_value"))) {
                val paths = nav.paths(listOf(origin), target, 8, 5, 500)
                assertEquals("unknown", paths.assessment.outcome)
                assertTrue(paths.paths.isEmpty())
                assertTrue(paths.assessment.relevantGaps.any { it.code?.contains("sub_ctx.command.invoke") == true })
            }
            assertEquals(raw, call.invokes, "Navigation must not manufacture a context-field target")
            assertEquals("witnessed_path", nav.paths(listOf(fn("Group.direct")), fn("Group.resolve_command"), 4, 5, 100).assessment.outcome)
            assertEquals("no_path_in_analyzed_graph", nav.paths(listOf(fn("constant")), command, 4, 5, 100).assessment.outcome)
            val callback = nav.paths(listOf(fn("Context.invoke")), fn("format_value"), 4, 5, 100)
            assertEquals("unknown", callback.assessment.outcome)
        } finally { context.executedFrontends.forEach { it.cleanup() } }
    }
}
