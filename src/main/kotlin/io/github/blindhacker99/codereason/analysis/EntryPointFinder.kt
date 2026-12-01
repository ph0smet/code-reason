package io.github.blindhacker99.codereason.analysis

import de.fraunhofer.aisec.cpg.TranslationResult
import de.fraunhofer.aisec.cpg.graph.declarations.Function
import de.fraunhofer.aisec.cpg.graph.declarations.Method
import de.fraunhofer.aisec.cpg.graph.declarations.Parameter
import de.fraunhofer.aisec.cpg.graph.declarations.Variable
import de.fraunhofer.aisec.cpg.graph.functions
import de.fraunhofer.aisec.cpg.graph.calls
import de.fraunhofer.aisec.cpg.graph.nodes
import java.io.File
import kotlinx.serialization.Serializable

@Serializable
data class EntryPoint(
    val functionId: String,
    val functionName: String,
    val file: String?,
    val line: Int?,
    val type: String,
    val framework: String?,
    val httpMethod: String?,
    val route: String?,
    val parameters: List<EntryPointParam>,
)

@Serializable
data class EntryPointParam(
    val name: String,
    val type: String?,
    val source: String?,
)

/** Exact function override. File and line are a pair; a simple name must resolve uniquely. */
@Serializable
data class EntryPointOverride(
    val action: String? = null,
    val functionName: String? = null,
    val file: String? = null,
    val line: Int? = null,
    val type: String? = null,
    val framework: String? = null,
    val httpMethod: String? = null,
    val route: String? = null,
)

private data class CodeAnnotation(val name: String, val arguments: String?) {
    val localName: String get() = name.substringAfterLast('.')
}

class EntryPointFinder(private val result: TranslationResult) {
    private data class PythonRouterRef(val file: String, val variable: String)
    private val pythonConstructors = result.calls.map { it.name.toString() }.toSet()
    private val hasFlask = pythonConstructors.any { it.endsWith(".Flask") || it.endsWith(".Blueprint") }
    private val hasFastApi = pythonConstructors.any { it.endsWith(".FastAPI") || it.endsWith(".APIRouter") }
    private val registeredBlueprintPrefixes by lazy {
        registeredPythonPrefixes("Blueprint", "register_blueprint", "url_prefix", registrationOverrides = true)
    }
    private val includedFastApiRouterPrefixes by lazy {
        registeredPythonPrefixes("APIRouter", "include_router", "prefix", registrationOverrides = false)
    }

    private fun registeredPythonPrefixes(
        constructorName: String,
        registrationName: String,
        prefixKeyword: String,
        registrationOverrides: Boolean,
    ): Map<PythonRouterRef, String> {
        val declarations = result.nodes.filterIsInstance<Variable>()
        val constructorCandidates = result.calls.filter { it.name.localName == constructorName }.mapNotNull { call ->
            val file = call.location?.artifactLocation?.sourcePath ?: return@mapNotNull null
            val line = call.location?.region?.startLine ?: return@mapNotNull null
            val variable = declarations.singleOrNull { declaration ->
                declaration.location?.artifactLocation?.sourcePath == file &&
                    declaration.location?.region?.startLine == line
            } ?: return@mapNotNull null
            val prefix = literalPythonPrefix(call.code, prefixKeyword)
            if (hasPrefixKeyword(call.code, prefixKeyword) && prefix == null) return@mapNotNull null
            PythonRouterRef(file, variable.name.localName) to prefix
        }
        val constructors = constructorCandidates.groupBy({ it.first }, { it.second })
            .mapNotNull { (ref, prefixes) ->
                if (prefixes.size == 1) ref to prefixes.single() else null
            }.toMap()
        val registrations = linkedMapOf<PythonRouterRef, MutableList<String?>>()
        result.calls.filter { it.name.localName == registrationName }.forEach { call ->
            val registrationFile = call.location?.artifactLocation?.sourcePath ?: return@forEach
            val argument = call.arguments.firstOrNull()?.code?.trim() ?: return@forEach
            val parts = argument.split('.')
            val candidates = constructors.keys.filter { ref ->
                when (parts.size) {
                    1 -> ref.file == registrationFile && ref.variable == parts[0]
                    2 -> File(ref.file).parent == File(registrationFile).parent &&
                        File(ref.file).nameWithoutExtension == parts[0] && ref.variable == parts[1]
                    else -> false
                }
            }
            if (candidates.size != 1) return@forEach
            val ref = candidates.single()
            val registrationPrefix = literalPythonPrefix(call.code, prefixKeyword)
            if (hasPrefixKeyword(call.code, prefixKeyword) && registrationPrefix == null) return@forEach
            val fullPrefix = if (registrationOverrides) registrationPrefix ?: constructors[ref]
                else joinRoutes(registrationPrefix, constructors[ref])
            registrations.getOrPut(ref) { mutableListOf() }.add(fullPrefix)
        }
        // One entry per function is currently representable; multiple registrations have
        // different routes, so leave their prefix uncomposed rather than choose one.
        return registrations.mapNotNull { (ref, prefixes) ->
            prefixes.singleOrNull()?.let { ref to it }
        }.toMap()
    }

    fun findEntryPoints(
        filter: String? = null,
        overrides: List<EntryPointOverride> = emptyList(),
    ): List<EntryPoint> {
        val entries = linkedMapOf<String, EntryPoint>()
        result.functions.filter { it.location != null }.forEach { func ->
            val file = func.location?.artifactLocation?.sourcePath.orEmpty()
            val entry = when {
                file.endsWith(".java") ->
                    detectSpringHandler(func) ?: detectServletHandler(func) ?: detectJaxRsHandler(func)
                file.endsWith(".py") ->
                    detectPythonWebHandler(func) ?: detectDjangoHandler(func)
                else -> null
            } ?: detectMain(func)
            if (entry != null) entries[entry.functionId] = entry
        }

        overrides.forEach { override ->
            val func = resolveOverride(override)
            val id = func.id.toString()
            when ((override.action ?: "include").lowercase()) {
                "exclude" -> entries.remove(id)
                "include" -> {
                    val base = entries[id]
                    val type = override.type ?: base?.type ?: "http_handler"
                    require(type == "http_handler" || type == "main") {
                        "Override type must be http_handler or main"
                    }
                    val framework = override.framework ?: base?.framework ?: if (type == "http_handler") "custom" else null
                    val method = if (type == "http_handler") override.httpMethod ?: base?.httpMethod ?: "ANY" else null
                    val route = if (type == "http_handler") override.route ?: base?.route else null
                    entries[id] = entry(func, type, framework, method, route)
                }
                else -> throw IllegalArgumentException("Override action must be include or exclude")
            }
        }

        val selected = when ((filter ?: "all").lowercase()) {
            "all" -> entries.values.toList()
            "http" -> entries.values.filter { it.type == "http_handler" }
            "cli" -> entries.values.filter { it.type == "main" }
            else -> throw IllegalArgumentException("filter must be http, cli, or all")
        }
        return selected.sortedWith(compareBy({ it.file ?: "" }, { it.line ?: 0 }, { it.functionName }))
    }

    private fun resolveOverride(override: EntryPointOverride): Function {
        require((override.file == null) == (override.line == null)) {
            "Override requires both file and line, or neither"
        }
        require(override.functionName != null || override.file != null) {
            "Override requires functionName or file+line"
        }
        val matches = result.functions.filter { func ->
            func.location != null &&
                (override.functionName == null ||
                    func.name.toString() == override.functionName ||
                    func.name.localName == override.functionName) &&
                (override.file == null ||
                    (func.location?.artifactLocation?.sourcePath?.endsWith(override.file) == true &&
                        func.location?.region?.startLine == override.line))
        }
        require(matches.isNotEmpty()) { "Override function not found: ${override.functionName ?: "${override.file}:${override.line}"}" }
        require(matches.size == 1) {
            "Ambiguous override function (${matches.size} matches). Add file+line: " +
                matches.take(10).joinToString("; ") { "${it.name} ${it.location?.artifactLocation?.sourcePath}:${it.location?.region?.startLine}" }
        }
        return matches.single()
    }

    private fun detectSpringHandler(func: Function): EntryPoint? {
        val method = func as? Method ?: return null
        val record = method.recordDeclaration ?: return null
        val classAnnotations = javaAnnotations(record.code)
        if (classAnnotations.none { it.localName == "Controller" || it.localName == "RestController" }) return null
        val mappings = mapOf(
            "GetMapping" to "GET", "PostMapping" to "POST", "PutMapping" to "PUT",
            "DeleteMapping" to "DELETE", "PatchMapping" to "PATCH", "RequestMapping" to "ANY",
        )
        val mapping = javaAnnotations(func.code).firstOrNull { it.localName in mappings } ?: return null
        val methodNames = Regex("RequestMethod\\.([A-Z]+)").findAll(mapping.arguments.orEmpty())
            .map { it.groupValues[1] }.distinct().toList()
        val httpMethod = if (methodNames.isNotEmpty()) methodNames.joinToString(",") else mappings.getValue(mapping.localName)
        val classRoute = classAnnotations.firstOrNull { it.localName == "RequestMapping" }?.route()
        return entry(func, "http_handler", "spring", httpMethod, joinRoutes(classRoute, mapping.route()))
    }

    private fun detectServletHandler(func: Function): EntryPoint? {
        val method = func as? Method ?: return null
        val servletMethods = mapOf("doGet" to "GET", "doPost" to "POST", "doPut" to "PUT",
            "doDelete" to "DELETE", "doPatch" to "PATCH", "service" to "ANY")
        val httpMethod = servletMethods[func.name.localName] ?: return null
        val record = method.recordDeclaration ?: return null
        if (record.superTypes.none { it.name.toString().substringAfterLast('.') == "HttpServlet" }) return null
        if (func.parameters.none { it.type.name.toString().endsWith("HttpServletRequest") }) return null
        return entry(func, "http_handler", "servlet", httpMethod, null)
    }

    private fun detectJaxRsHandler(func: Function): EntryPoint? {
        val method = func as? Method ?: return null
        val classAnnotations = javaAnnotations(method.recordDeclaration?.code)
        val annotations = javaAnnotations(func.code)
        val verbs = setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
        val verb = annotations.firstOrNull { it.localName in verbs } ?: return null
        val classRoute = classAnnotations.firstOrNull { it.localName == "Path" }?.route()
        val methodRoute = annotations.firstOrNull { it.localName == "Path" }?.route()
        if (classRoute == null && methodRoute == null) return null
        return entry(func, "http_handler", "jaxrs", verb.localName, joinRoutes(classRoute, methodRoute))
    }

    private fun detectPythonWebHandler(func: Function): EntryPoint? {
        for (annotation in func.annotations) {
            val name = annotation.name.toString()
            val receiver = name.substringBeforeLast('.', "")
            val decorator = name.substringAfterLast('.')
            val route = annotation.members.firstOrNull {
                it.name.localName == "annotationArg0" || it.name.localName == "path" || it.name.localName == "rule"
            }?.value?.code?.trim('"', '\'')
            val methods = annotation.members.firstOrNull { it.name.localName == "methods" }?.value?.code
                ?.let(::parseHttpMethods)
            if (hasFlask && decorator == "route" && receiver.isNotEmpty()) {
                val file = func.location?.artifactLocation?.sourcePath.orEmpty()
                val prefix = registeredBlueprintPrefixes[PythonRouterRef(file, receiver)]
                return entry(func, "http_handler", "flask", methods ?: "GET", joinRoutes(prefix, route))
            }
            val verbs = setOf("get", "post", "put", "delete", "patch", "head", "options")
            if (hasFastApi && receiver.isNotEmpty() && (decorator in verbs || decorator == "api_route")) {
                val httpMethod = if (decorator == "api_route") methods ?: "ANY" else decorator.uppercase()
                val file = func.location?.artifactLocation?.sourcePath.orEmpty()
                val prefix = includedFastApiRouterPrefixes[PythonRouterRef(file, receiver)]
                return entry(func, "http_handler", "fastapi", httpMethod, joinRoutes(prefix, route))
            }
        }
        return null
    }

    private fun detectDjangoHandler(func: Function): EntryPoint? {
        val first = func.parameters.firstOrNull() ?: return null
        val file = func.location?.artifactLocation?.sourcePath.orEmpty().replace('\\', '/')
        val djangoPath = file.endsWith("/views.py") || file == "views.py" || file.contains("/views/")
        if (first.type.name.toString().endsWith("HttpRequest") ||
            (first.name.localName == "request" && djangoPath)) {
            return entry(func, "http_handler", "django", "ANY", null)
        }
        return null
    }

    private fun detectMain(func: Function): EntryPoint? {
        if (func.name.localName != "main") return null
        return entry(func, "main", null, null, null)
    }

    private fun entry(func: Function, type: String, framework: String?, httpMethod: String?, route: String?): EntryPoint =
        EntryPoint(
            functionId = func.id.toString(),
            functionName = func.name.toString(),
            file = func.location?.artifactLocation?.sourcePath,
            line = func.location?.region?.startLine,
            type = type,
            framework = framework,
            httpMethod = httpMethod,
            route = route,
            parameters = func.parameters.map { param ->
                EntryPointParam(param.name.localName, param.type.name.toString(), classifyParamSource(param, framework, route))
            },
        )

    private fun classifyParamSource(param: Parameter, framework: String?, route: String?): String? {
        val annotationNames = param.annotations.map { it.name.localName } + javaAnnotations(param.code).map { it.localName }
        for (name in annotationNames) {
            when (name) {
                "RequestParam", "QueryParam" -> return "query"
                "PathVariable", "PathParam" -> return "path"
                "RequestBody" -> return "body"
                "RequestHeader", "HeaderParam" -> return "header"
                "CookieValue", "CookieParam" -> return "cookie"
            }
        }
        if (framework == "servlet") {
            val type = param.type.name.toString()
            if (type.endsWith("HttpServletRequest")) return "request"
            if (type.endsWith("HttpServletResponse")) return "response"
        }
        if (framework == "django" && param.name.localName == "request") return "request"
        if (framework == "fastapi") {
            return if (route?.contains("{${param.name.localName}}") == true) "path" else "query"
        }
        return null
    }

    private fun parseHttpMethods(code: String): String? {
        val verbs = setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
        val methods = Regex("[\\\"']([A-Za-z]+)[\\\"']").findAll(code)
            .map { it.groupValues[1].uppercase() }.filter { it in verbs }.distinct().toList()
        return methods.takeIf { it.isNotEmpty() }?.joinToString(",")
    }

    private fun CodeAnnotation.route(): String? {
        val args = arguments ?: return null
        return Regex("[\\\"']([^\\\"']+)[\\\"']").find(args)?.groupValues?.get(1)
    }

    private fun joinRoutes(parent: String?, child: String?): String? {
        if (parent == null && child == null) return null
        val parts = listOfNotNull(parent, child).map { it.trim('/') }.filter { it.isNotEmpty() }
        return if (parts.isEmpty()) "/" else "/" + parts.joinToString("/")
    }

    private fun hasPrefixKeyword(code: String?, keyword: String): Boolean =
        Regex("""\b${Regex.escape(keyword)}\s*=""").containsMatchIn(code.orEmpty())

    private fun literalPythonPrefix(code: String?, keyword: String): String? =
        Regex("""\b${Regex.escape(keyword)}\s*=\s*['\"]([^'\"]*)['\"]""")
            .find(code.orEmpty())?.groupValues?.get(1)

    /** CPG's Java frontend currently retains annotation text in code but may leave annotations empty. */
    private fun javaAnnotations(code: String?): List<CodeAnnotation> {
        val source = code?.trimStart() ?: return emptyList()
        val annotations = mutableListOf<CodeAnnotation>()
        var index = 0
        while (index < source.length && source[index] == '@') {
            index++
            val nameStart = index
            while (index < source.length && (source[index].isLetterOrDigit() || source[index] == '_' || source[index] == '.')) index++
            if (index == nameStart) break
            val name = source.substring(nameStart, index)
            while (index < source.length && source[index].isWhitespace()) index++
            var arguments: String? = null
            if (index < source.length && source[index] == '(') {
                val start = ++index
                var depth = 1
                var quote: Char? = null
                while (index < source.length && depth > 0) {
                    val char = source[index]
                    if (quote != null) {
                        if (char == '\\') index++ else if (char == quote) quote = null
                    } else {
                        when (char) {
                            '\'', '"' -> quote = char
                            '(' -> depth++
                            ')' -> depth--
                        }
                    }
                    index++
                }
                if (depth != 0) break
                arguments = source.substring(start, index - 1)
            }
            annotations.add(CodeAnnotation(name, arguments))
            while (index < source.length && source[index].isWhitespace()) index++
        }
        return annotations
    }
}
