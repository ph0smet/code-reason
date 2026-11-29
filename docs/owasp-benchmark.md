# Pinned OWASP repository benchmark

The opt-in `owaspBenchmark` task measures Code Reason against source from the official [OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) and [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython). Their `expectedresults` CSV files provide independent case-level labels. The fetch script checks out exact commits and keeps the GPL-licensed source under ignored `build/owasp-benchmarks`; it is not copied into this repository.

```sh
bash scripts/fetch-owasp-benchmarks.sh
PYTHONPATH="$site_packages" JEP_LIBRARY_PATH="$site_packages/jep" ./gradlew owaspBenchmark --no-daemon
```

Set up JEP as described in [the curated benchmark guide](benchmark.md#run-locally). To use a different checkout, pass `-PowaspBenchmarkRoot=/path/to/parent` with `java` and `python` children at the exact pinned commits. `-PowaspBenchmarkPerLabel=10` increases the number selected per vulnerability class and label from the default of five. Selection is stable: for each language, class, and label, the task sorts case IDs by SHA-256 and takes the first N. No detection result enters selection.

The task analyzes selected test case files together with the benchmark's shared helpers, and Python's Flask app entrypoint. It runs the production CPG configuration and the SQL injection, command injection, and XSS catalogs. A positive is detected when an unsanitized path has a sink in the labeled case file. This is a **case-level** comparison; OWASP's CSV does not specify source and sink lines. The JSON report also records path endpoints with source locations, consecutive CPG DFG edges, inferred and unresolved calls, recognized HTTP handlers, analysis and catalog scan time, heap used after analysis, serialized path bytes, and report bytes. It records the SHA-256 of the resolved CPG core jar because the current dependency is a mutable `main-SNAPSHOT`.

Results are written to `build/reports/owasp-benchmark/results.json` and `results.md`. Detection misses do not fail the task. Setup or parsing errors do fail. CI fetches the pinned repositories, runs the task, and uploads `code-reason-owasp-benchmark` on every pull request and main push.

## First local baseline

On macOS arm64, Java 21, Python 3.14, and JEP 4.3.1, the 24-case sample yielded **4 TP, 8 FN, 2 FP, 10 TN** before benchmark-driven fixes. Java: 2 TP, 4 FN, 0 FP, 6 TN. Python: 2 TP, 4 FN, 2 FP, 4 TN. All selected case files had a recognized HTTP entrypoint. The 12 Java cases and 21 helper files took about 7.3 seconds to build a CPG; the 12 Python cases, app file, and five helpers took about 0.3 seconds. These are single-run observations, not stable performance estimates.

The sampled misses show specific work: Java SQL paths through `Statement.addBatch`, Spring JDBC `queryForList`, collections, and interface dispatch; Java XSS through `getParameterMap` and an inner method; Python command paths through wrappers, request form iteration, and encode/decode operations; Python XSS through raw Flask handler responses. The two Python false positives are safe command cases where a tainted collection or config value is overwritten with a constant before execution. We will fix those as general data-flow or catalog behaviors and rerun this unchanged sample.

After adding those catalog and graph-path precision changes, the same sample locally reports **8 TP, 4 FN, 0 FP, 12 TN**. The remaining misses are Java command injection through interface dispatch and `ProcessBuilder` construction (`BenchmarkTest00159`), Java SQL through a list and JDBC batch (`BenchmarkTest00847`), and Python command injection through form-key iteration and encoding (`BenchmarkTest00432`) or list append into a `subprocess.run` argument (`BenchmarkTest01191`). These are visible gaps, not safety claims. CI's artifact for each commit is the current measurement.

The default 60-case sample (five cases per class and label per language) exposes more limits: **17 TP, 13 FN, 4 FP, 26 TN** in the same local setup. One false positive follows a constant branch that is unreachable for the literals in that case; two paths mix sources across unrelated cases through inferred calls; and one passes a value in Flask response headers through a raw-return sink even though the body is constant. This larger sample is now CI's default. The 24-case numbers above remain a before/after comparison on a strict subset.

Parallel CPG frontend execution produced one varying inferred cross-case path across repeated runs. Production and benchmark analysis now disable parallel frontends. Three consecutive local 60-case runs after that change had identical case verdicts, while analysis and scan times still varied. This does not establish stability on every host or future CPG snapshot; compare the recorded CPG jar hash before comparing scores.

This sample does not represent the full OWASP scorecard. It analyzes source without running the web apps or loading all runtime dependencies. OWASP's labels establish expected vulnerabilities, but a missed finding can reflect missing CPG edges, unresolved calls, unsupported framework semantics, or a catalog gap. Heap is an observed point-in-time value, not peak process memory. Serialized evidence bytes indicate response size, not an exact agent token count.
