package io.github.blindhacker99.codereason.tools

import de.fraunhofer.aisec.cpg.graph.Node
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/** Source-backed identity that survives a fresh analysis of unchanged source in the same checkout. */
internal fun sourceAnchorId(node: Node): String? {
    val location = node.location ?: return null
    val file = location.artifactLocation.fileName
    val region = location.region
    val parts = listOf(
        "v1", file.replace('\\', '/'), node::class.qualifiedName.orEmpty(),
        region.startLine.toString(), region.startColumn.toString(),
        region.endLine.toString(), region.endColumn.toString(), node.code.orEmpty(),
    )
    val digest = MessageDigest.getInstance("SHA-256")
        .digest(parts.joinToString("\u0000").toByteArray(StandardCharsets.UTF_8))
    return "source-v1-" + digest.take(16).joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
