package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.sarif.PhysicalLocation
import java.io.File

/** CPG's fileName is only a basename; use the URI to distinguish app and dependency files. */
val PhysicalLocation.ArtifactLocation.sourcePath: String
    get() {
        val source = uri?.normalize() ?: return fileName
        return when (source.scheme) {
            null -> File(source.path).absoluteFile.normalize().path
            "file" -> if (File.separatorChar == '/' && source.path.startsWith('/')) source.path
                else File(source).absoluteFile.normalize().path
            else -> source.toString()
        }
    }
