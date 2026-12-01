# Build-aware dependency context

`reason_analyze_project` accepts an optional `dependencyContext`. Source-only analysis remains the default. The server reads existing context; it does not run a build or install project dependencies.

```json
{
  "path": "/projects/petclinic/src/main/java",
  "dependencyContext": {
    "projectRoot": "/projects/petclinic",
    "javaClasspathFile": "/projects/petclinic/target/analysis-classpath.txt",
    "javaSourceRoots": ["src/main/java"]
  }
}
```

Export the classpath with the project's build, for example `mvn dependency:build-classpath -Dmdep.outputFile=target/analysis-classpath.txt`. `javaClasspath` can supply existing jar paths directly. A classpath export uses the host path separator or newlines. Relative paths resolve against `projectRoot`; when context is supplied without a root, code-reason searches upward for the nearest build manifest. The selected application files must be inside that root. Conventional `src/main/java` is also added for type resolution when present. Additional source roots assist symbol/type resolution; they do not add application bodies to the CPG. Analyze a containing source tree when those bodies are needed.

Code-reason uses upstream [JavaFrontendConfiguration](https://github.com/Fraunhofer-AISEC/cpg/blob/v11.0.6/cpg-language-java/src/main/kotlin/de/fraunhofer/aisec/cpg/frontends/java/JavaFrontendConfiguration.kt), including its existing JavaParser jar/source/JDK solvers. Reading a Maven or Gradle manifest does not resolve managed dependency versions. The export is authoritative; the response records each jar's path, SHA-256, available Maven coordinates and manifest implementation version. Resolved signatures are useful even when external method bodies remain inferred.

For Python, supply an existing virtualenv or installed package directory:

```json
{
  "path": "/projects/tutorial/flaskr",
  "dependencyContext": {
    "projectRoot": "/projects/tutorial",
    "pythonEnvironment": "/projects/tutorial/.venv"
  }
}
```

Alternatively, `resolvePythonImports: true` asks CPG to find an existing `.venv`, `venv`, `env`, or installed `vendor` environment. Code-reason reuses [PythonBuildDetector](https://github.com/Fraunhofer-AISEC/cpg/blob/v11.0.6/cpg-language-python/src/main/kotlin/de/fraunhofer/aisec/cpg/frontends/python/PythonBuildDetector.kt) with `install=false`, then enables its include paths and transitive import-source analysis. The native JEP bridge environment is separate and is never silently treated as project dependencies. Application file enumeration excludes configured environments, virtualenvs, and common generated directories; an explicitly selected directory can still be analyzed directly.

The response's `dependencyContext` records manifest/export hashes, actual jar versions, Python distribution versions and METADATA/RECORD hashes, include paths, source roots, and notes when context is missing. Up to 1,000 jars, 100 additional source roots and 500 distribution records are supported; the classpath export is bounded at 4 MiB. Distribution metadata truncation is explicit. Python source loading can expand the graph substantially. Missing native modules, dynamic imports, callbacks, and unmodeled effects remain limitations.

## Versioned model evidence

`semanticModels` lists model definitions and implementation revisions. Edge evidence includes compact `models` references; traces and scan findings aggregate the references as `modelsUsed`. Endpoint assessments distinguish actual witness `modelsUsed` from `modelsConsidered` in bounded cones. Untargeted DFG exploration reports `modelsTraversed`. These fields identify modeled evidence; they do not assert that a model is correct for every custom receiver or library implementation. A null library version means that version was not checked for that edge.

Existing bounded collection, content and source-semantics models expose their implementation revisions and documented pattern limits. Python append/index and Java list-index models are revision 2 after direct-alias escape guards; other earlier models remain revision 1. CPG function-summary and opaque-call propagation are identified separately using the actual CPG core artifact version. An opaque-call model is possible dependence in the current graph, not a validated runtime library contract.

The new `werkzeug-password-hash-content` revision 1 models password content influencing the result of the installed `werkzeug.security.generate_password_hash` if it succeeds. It requires Werkzeug **3.1.9** and a resolved callee in that environment's `werkzeug/security.py`; local same-named helpers do not match. Positional and named password arguments, including import aliases, are supported. Unsupported versions or argument forms produce source-located skip diagnostics. The model records the module source hash and actual library version. It is not a generic sanitizer or an escaping model.

In pinned Flaskr with full dependency bodies, the password-to-bound-SQL-values question was unresolved before this summary. The versioned summary supplies an observed witness; the password-to-SQL-text negative remains scoped no-path. CI requires both outcomes and the expected model reference. This is a focused content-dependence model, not general cryptographic, framework, or heap completeness.

## Reproduce the application comparison

```sh
bash scripts/fetch-real-app-benchmarks.sh
bash scripts/prepare-real-app-dependencies.sh
./gradlew realAppBenchmark --no-daemon
./gradlew realAppBenchmark --no-daemon \
  -PrealAppJavaClasspath="$PWD/build/real-app-dependencies/petclinic-classpath.txt" \
  -PrealAppPythonEnvironment="$PWD/build/real-app-dependencies/flaskr" \
  -PrealAppRequireModels=true \
  -PrealAppBenchmarkOutput=build/reports/dependency-context/results.json
```

Use the usual JEP setup. The preparation script exports PetClinic's pinned Maven build classpath and creates a separate analysis environment using the [pinned Flaskr requirements](../src/test/resources/benchmark/flaskr-analysis-requirements.txt). [Flask 3.1.3](https://pypi.org/project/Flask/3.1.3/) is an explicit analysis-environment choice; Flaskr's source manifest itself leaves Flask unpinned. Exact installed versions and wheel download hashes are retained in the pip report. Nothing is installed by the analysis server.

The original 27 app labels are preserved, with two additional source-reviewed password positive/negative labels. Source-only mode requires its covered labels to remain covered; dependency mode preserves positives and rejects labeled FP/FN regressions while allowing explicit unknown negatives. CI runs both app modes and both MCP modes, and uploads dependency-context reports.

## Measured tradeoffs

Local comparison on Java 21.0.10, Python 3.14 and CPG 11.0.6 (core SHA-256 `5b48324b45a9638977b6697cc708cae1b54841a004f8713945d019013fb08c1f`):

| Application / context | App calls concrete / inferred / no target | Return types other than unknown / auto / dynamic | Translation units / graph nodes | Task outcomes TP / scoped TN / unknown |
| --- | --- | ---: | ---: | --- |
| PetClinic / source only | 84 / 170 / 20 | 118 / 274 | 30 / 2,884 | 7 / 5 / 0 |
| PetClinic / 159 exported jars | 84 / 190 / 0 | 274 / 274 | 30 / 3,014 | 7 / 5 / 0 |
| Flaskr / source only | 13 / 34 / 40 | 0 / 87 | 4 / 870 | 8 / 9 / 0 |
| Flaskr / installed dependencies + summary | 44 / 12 / 31 | 26 / 87 | 114 / 122,560 | 8 / 7 / 2 |

Known type counts include resolved signatures such as Java `void`; they do not imply concrete external bodies. Call/type counts include application calls only; unit/node counts include imported dependencies. HTTP entries remain 17 and 8. Both modes preserve the original positive labels with no labeled false positives or false negatives. The two full-context unknowns are the existing Flaskr create-to-unrelated-helper slice/path negatives: expanded dependency bodies exhaust the configured call-depth/work scope. They are not counted as true negatives.

A separate MCP stdio run used five serial warm samples per query after one analysis. These are local observations, not population latency estimates:

| Application / context | Analyze ms / response bytes | Selected DFG query median ms / response bytes |
| --- | ---: | ---: |
| PetClinic / source only | 1,159.8 / 4,811 | 7.6 / 57,066 |
| PetClinic / exported jars | 1,465.5 / 49,360 | 6.8 / 51,800 |
| Flaskr / source only | 182.8 / 4,813 | 6.3 / 16,518 |
| Flaskr / installed dependencies + summary | 21,356.8 / 7,233 | 701.3 / 72,734 |

The selected questions are PetClinic request parameter to repository argument and Flaskr username to bound SQL values, both witnessed. Flaskr username to SQL text remains scoped no-path (5.5 ms / 13,736 bytes source-only; 686.2 ms / 69,778 bytes with imports). Full Python imports improve resolution and expose real bodies at a substantial analysis, query and memory cost; they remain opt-in. JSON artifacts include individual samples, task/assessment bytes, graph diagnostics, dependency hashes, and model use. CI reruns the measurements on Linux/Python 3.12 rather than asserting identical timing or graph counts across hosts.

Application call diagnostics use complete source URIs, so dependency files named `auth.py` or `__init__.py` are not counted as app files. Public locations and selectors now use full source paths while continuing to accept suffixes. Source anchors are `source-v2-*` and include the full path. Re-resolve old v1 anchors and rerun old finding IDs after this upgrade; unchanged source retains reusable v2 anchors on subsequent analyses in the same checkout/frontend.
