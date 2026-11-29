# Pinned OWASP repository benchmark

The opt-in `owaspBenchmark` task measures Code Reason against source from the official [OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) and [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython). Their `expectedresults` CSV files provide independent case-level labels. The fetch script checks out exact commits and keeps the GPL-licensed source under ignored `build/owasp-benchmarks`; it is not copied into this repository.

```sh
bash scripts/fetch-owasp-benchmarks.sh
PYTHONPATH="$site_packages" JEP_LIBRARY_PATH="$site_packages/jep" ./gradlew owaspBenchmark --no-daemon
```

Set up JEP as described in [the curated benchmark guide](benchmark.md#run-locally). To use a different checkout, pass `-PowaspBenchmarkRoot=/path/to/parent` with `java` and `python` children at the exact pinned commits. `-PowaspBenchmarkPerLabel=10` increases the number selected per vulnerability class and label from the default of five. Selection is stable: for each language, class, and label, the task sorts case IDs by SHA-256 and takes the first N. No detection result enters selection.

The task analyzes selected test case files together with the benchmark's shared helpers, and Python's Flask app entrypoint. It runs the production CPG configuration and the SQL injection, command injection, and XSS catalogs. A case-level finding requires an unsanitized path with a sink in the labeled case file **and a source in that case or a shared helper**. A source in another selected test case does not determine either a true positive or a false positive for the case. The JSON report retains all such cross-case paths and counts as graph precision diagnostics. This is a **case-level** comparison; OWASP's CSV does not specify source and sink lines. The JSON report also records path endpoints with source locations, consecutive CPG DFG edges, inferred and unresolved calls, recognized HTTP handlers, analysis and catalog scan time, heap used after analysis, serialized path bytes, and report bytes. It records the resolved CPG core artifact name and SHA-256. The build pins CPG `11.0.5`.

Each repository run also times one bounded warm query for HTTP entrypoints, a caller-to-callee slice and path, forward DFG traversal from a finding's source, and evidence-chain construction. The chosen entrypoint and finding come from a deterministic ordering. These probe timings exercise the same analysis helpers as the MCP tools; they exclude transport and serialization overhead and have no independent correctness labels. They are single-run diagnostics, not steady-state latency claims.

Results are written to `build/reports/owasp-benchmark/results.json` and `results.md`. Detection misses do not fail the task. Setup or parsing errors do fail. CI fetches the pinned repositories, runs the task, and uploads `code-reason-owasp-benchmark` on every pull request and main push.

## First local baseline

On macOS arm64, Java 21, Python 3.14, and JEP 4.3.1, the 24-case sample yielded **4 TP, 8 FN, 2 FP, 10 TN** before benchmark-driven fixes. Java: 2 TP, 4 FN, 0 FP, 6 TN. Python: 2 TP, 4 FN, 2 FP, 4 TN. All selected case files had a recognized HTTP entrypoint. The 12 Java cases and 21 helper files took about 7.3 seconds to build a CPG; the 12 Python cases, app file, and five helpers took about 0.3 seconds. These are single-run observations, not stable performance estimates.

The sampled misses exposed Java SQL paths through `Statement.addBatch`, Spring JDBC `queryForList`, collections, and interface dispatch; Java XSS through `getParameterMap` and an inner method; Python command paths through wrappers, request form iteration, and encode/decode operations; and Python XSS through raw Flask handler responses. The two Python false positives were safe command cases where a tainted collection or config value was overwritten with a constant before execution.

After the first catalog and graph-path precision changes, the same 24-case sample locally reported **8 TP, 4 FN, 0 FP, 12 TN**. Later collection summaries closed `BenchmarkTest00847` and `BenchmarkTest01191` in the larger sample. The 24-case figures are historical and use earlier code; CI's artifact for each commit is the current measurement.

The first 60-case report claimed **17 TP, 13 FN, 4 FP, 26 TN**. Its scorer credited two positives from sources in unrelated test cases. An intermediate scorer that corrected positive labels only reported **15 TP, 15 FN, 4 FP, 26 TN** on that earlier implementation. Both historical results differ from the current symmetric case-level rule; do not compare their aggregate scores directly with the current report.

After the collection and ConfigParser summaries, framework catalog additions, Flask response-header filter, ESAPI sanitizer, and CPG 11.0.5 pin, the unchanged 60-case sample locally reports **24 TP, 6 FN, 2 FP, 28 TN** on macOS arm64, Java 21, Python 3.14, and JEP 4.3.1. The six misses cover Java interface dispatch and helper flows (`BenchmarkTest00159`, `00679`, `00737`, `01940`), Java request-name iteration and switch handling (`01442`), and Python form-key iteration with encoding (`00432`). The two false positives (`01068`, `01672`) follow infeasible constant branches; `01672` also has inferred cross-case paths. These are open accuracy gaps, not evidence of safety.

The same local run observed 42 Java and 2 Python paths whose source belonged to a different selected test case. The scorer excludes these paths from case-level verdicts but reports them because they expose inferred call or data-flow precision problems in the combined graph. This count is not a precision rate; the sampled cases are independent benchmark applications analyzed together for efficiency.

Parallel CPG frontend execution produced one varying inferred cross-case path across repeated runs. Production and benchmark analysis now disable parallel frontends. Three consecutive local 60-case runs after that change had identical case verdicts, while analysis and scan times still varied. This does not establish stability on every host or future CPG release; compare the recorded CPG artifact and hash before comparing scores.

This sample does not represent the full OWASP scorecard. It analyzes source without running the web apps or loading all runtime dependencies. OWASP's labels establish expected vulnerabilities, but a missed finding can reflect missing CPG edges, unresolved calls, unsupported framework semantics, or a catalog gap. Heap is an observed point-in-time value, not peak process memory. Serialized evidence bytes indicate response size, not an exact agent token count.
