package io.github.blindhacker99.codereason

import io.github.blindhacker99.codereason.tools.selectSources
import io.github.blindhacker99.codereason.tools.toSchema
import java.io.File
import java.nio.file.Files
import kotlin.test.*

class SourceSelectionTest {
    @Test
    fun `preflight options are optional in the actual MCP schema`() {
        val schema = io.github.blindhacker99.codereason.model.AnalyzeProjectPayload::class.toSchema()
        assertEquals(listOf("path"), schema.required)
    }

    @Test
    fun `production default and explicit test selection remain distinct`() {
        val root = Files.createTempDirectory("source-selection").toFile()
        try {
            fun source(path: String) = File(root, path).apply { parentFile.mkdirs(); writeText("class Example {}") }
            val prod = source("src/main/java/Example.java")
            val test = source("src/test/java/Example.java")
            source("examples/Example.java")
            source("build/Generated.java")
            assertEquals(listOf(prod.canonicalFile), selectSources(root, listOf("java"), null, false).files)
            assertEquals(3, selectSources(root, listOf("java"), null, true).files.size)
            assertEquals(listOf(test.canonicalFile), selectSources(root, null, listOf("src/test/java"), false).files)
            assertFailsWith<IllegalArgumentException> { selectSources(root, listOf("ruby"), null, false) }
            assertFailsWith<IllegalArgumentException> { selectSources(root, emptyList(), null, false) }
            assertFailsWith<IllegalArgumentException> { selectSources(root, null, listOf("missing"), false) }
            assertFailsWith<IllegalArgumentException> { selectSources(root, null, listOf(".."), false) }
        } finally { root.deleteRecursively() }
    }

    @Test
    fun `Java package metadata identifies overly deep roots without reading comments as packages`() {
        val root = Files.createTempDirectory("package-selection").toFile()
        try {
            val pkg = File(root, "demo").apply { mkdirs() }
            File(pkg, "Entry.java").writeText("/* package imaginary; */\npackage demo; class Entry {}")
            val good = selectSources(root, listOf("java"), null, false)
            assertEquals(listOf(root.canonicalPath), good.report.javaPackageRoots)
            assertFalse(good.report.notes.any { it.startsWith("JAVA_ROOT_TOO_DEEP") })
            val deep = selectSources(pkg, listOf("java"), null, false)
            assertTrue(deep.report.notes.any { it.startsWith("JAVA_ROOT_TOO_DEEP") })
        } finally { root.deleteRecursively() }
    }
}
