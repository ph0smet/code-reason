# CPG-only inferred-return reproduction

This standalone Gradle application depends on CPG and kotlinx JSON. It imports no code-reason classes and applies no code-reason summaries, extraction helpers, or context guards.

`Returns.java` and `returns.py` each contain a positive call, an unrelated constant caller, and two calls in the same function where only the first receives the selected input. Missing library bodies are intentional. The runner compares raw DFG reachability with the default context- and field-sensitive CPG `dataFlow` query. It records raw edges and their call-site push/pop contexts, checks extraction of the positive query witness, and fails if any of the expected query outcomes changes.

With Java 21 and the JEP environment from [the benchmark setup](../../docs/benchmark.md#run-locally):

```sh
bash scripts/compare-cpg-inferred-returns.sh
# Or one version:
./gradlew -p experiments/cpg-inferred-returns run -PcpgVersion=11.0.6 \
  -PreproOutput=/tmp/cpg-return-report.json --no-daemon
```

The first command writes both versioned JSON reports under `build/reports/cpg-inferred-returns`. Pass `--offline` to the script after dependencies are cached. The report records fixture hashes, the exact resolved CPG core jar hash, raw paths, context metadata, extracted query paths, analysis/query time and host Java version. File size measures the complete UTF-8 JSON report. CI runs both pinned releases and uploads the reports as `code-reason-cpg-inferred-returns`.

See the [investigation disposition](../../docs/cpg-inferred-returns.md). These fixtures test shared inferred-return context, not general Java/Python resolution or runtime completeness.
