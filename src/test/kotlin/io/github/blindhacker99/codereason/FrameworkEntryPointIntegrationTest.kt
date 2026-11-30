package io.github.blindhacker99.codereason

import io.github.blindhacker99.codereason.analysis.EntryPointFinder
import io.github.blindhacker99.codereason.analysis.EntryPointOverride
import io.github.blindhacker99.codereason.analysis.analyzeProjectSources
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class FrameworkEntryPointIntegrationTest {
    @Test
    fun `detects framework handlers without unrelated helpers and applies exact overrides`() {
        val root = File("src/test/resources/fixtures/entrypoints_v2").canonicalFile
        val sources = root.walkTopDown().filter { it.isFile && it.extension in setOf("java", "py") }
            .sortedBy { it.path }.toList()
        val analysis = analyzeProjectSources(sources, root)
        try {
            val finder = EntryPointFinder(analysis.result)
            val entries = finder.findEntryPoints("http")
            fun named(name: String) = entries.single { it.functionName.endsWith(name) }

            val springGet = named("SpringEndpoints.item")
            assertEquals("spring", springGet.framework)
            assertEquals("GET", springGet.httpMethod)
            assertEquals("/api/items/{id}", springGet.route)
            assertEquals("path", springGet.parameters.single().source)

            val springPost = named("SpringEndpoints.upload")
            assertEquals("POST", springPost.httpMethod)
            assertEquals("/api/upload", springPost.route)
            assertEquals("body", springPost.parameters.single().source)

            val jaxrs = named("ResourceEndpoints.health")
            assertEquals("jaxrs", jaxrs.framework)
            assertEquals("/v1/health", jaxrs.route)

            val servlet = named("ServletEndpoints.doGet")
            assertEquals("servlet", servlet.framework)
            assertEquals("request", servlet.parameters.first().source)
            assertEquals("response", servlet.parameters.last().source)

            val flask = named("flask_hello")
            assertEquals("flask", flask.framework)
            assertEquals("GET,POST", flask.httpMethod)
            assertEquals("/hello", flask.route)
            assertEquals("flask", named("flask_blue").framework)
            assertEquals("/api/blue", named("flask_blue").route)
            assertEquals("/mounted/child", named("flask_mounted").route)

            val fastapi = named("fastapi_item")
            assertEquals("fastapi", fastapi.framework)
            assertEquals("GET", fastapi.httpMethod)
            assertEquals("path", fastapi.parameters.single().source)
            assertEquals("POST", named("fastapi_create").httpMethod)
            assertEquals("/api/v1/create", named("fastapi_create").route)
            assertEquals("/api/items/{item_id}", named("router_item").route)
            assertEquals("PUT,PATCH", named("fastapi_multi").httpMethod)

            assertEquals("django", named("dashboard").framework)
            assertFalse(entries.any { it.functionName.endsWith("NotAServlet.doGet") })
            assertFalse(entries.any { it.functionName.endsWith("NotAServlet.fake") })
            assertFalse(entries.any { it.functionName.endsWith("plain") })
            assertFalse(entries.any { it.functionName.endsWith("normalize") })
            assertFalse(entries.any { it.functionName.endsWith("SpringEndpoints.custom") })
            assertEquals(entries.size, entries.map { it.functionId }.distinct().size)

            val overrides = listOf(
                EntryPointOverride(
                    functionName = "benchmark.entrypoints.SpringEndpoints.custom",
                    framework = "custom", httpMethod = "POST", route = "/hook",
                ),
                EntryPointOverride(action = "exclude", functionName = "benchmark.entrypoints.SpringEndpoints.upload"),
                EntryPointOverride(file = "FrameworkEndpoints.java", line = 32,
                    framework = "custom", httpMethod = "GET", route = "/manual"),
            )
            val customized = finder.findEntryPoints("http", overrides)
            assertTrue(customized.any { it.functionName.endsWith("SpringEndpoints.custom") && it.route == "/hook" })
            assertTrue(customized.any { it.functionName.endsWith("NotAServlet.doGet") && it.route == "/manual" })
            assertFalse(customized.any { it.functionName.endsWith("SpringEndpoints.upload") })

            val ambiguous = assertFailsWith<IllegalArgumentException> {
                finder.findEntryPoints(overrides = listOf(EntryPointOverride(functionName = "doGet")))
            }
            assertTrue(ambiguous.message.orEmpty().contains("Ambiguous override function"))
        } finally {
            analysis.context.executedFrontends.forEach { it.cleanup() }
        }
    }
}
