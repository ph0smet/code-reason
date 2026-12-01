# MCP stdio agent-style workload

The [workload script](../scripts/benchmark-mcp-workload.py) launches the installed `code-reason --stdio` server and speaks MCP JSON-RPC through its real stdin/stdout streams. It checks the exact pinned Spring PetClinic, Flaskr and FastAPI full-stack revisions in the [real-app task manifest](../src/test/resources/benchmark/real-app-tasks.json), analyzes each source tree, then runs a serial sequence of agent-facing questions: find HTTP handlers, inspect direct callees, get a bounded call slice and path, query value flow, trace an evidence chain, and scan the SQL catalog. The Flask sequence resolves an ambiguous source line before querying, as an agent would. The same server process is reused across all three analyses. The third app uses discovered handler IDs, source-locked labels and selected lookup/registration/pagination arguments; its SQLModel calls are not scored with the Flask SQL catalog.

```sh
bash scripts/fetch-real-app-benchmarks.sh
./gradlew installDist --no-daemon
PYTHONPATH="$site_packages" JEP_LIBRARY_PATH="$site_packages/jep" \
  python3 scripts/benchmark-mcp-workload.py --repeats 5
```

Set up JEP 4.3.1 as in the [curated benchmark guide](benchmark.md#run-locally). The script writes JSON, Markdown, and server stderr under ignored `build/reports/mcp-workload`. CI runs it after the real-app benchmark and uploads those files. It fails on a malformed or interrupted MCP stream, tool error, missing tool, unresolved selector, or stale repository revision. CPG diagnostics go to stderr so they cannot break the stdio protocol.

The report records process startup and handshake time, each analysis round trip, and five serial samples per query by default. Times include local MCP framing, tool execution, and serialization. Response and content sizes are exact UTF-8 bytes for this run, not token counts. The median and min/max describe those five calls only; they are not population latency estimates. The script excludes source fetch, Gradle build, agent thinking, and network latency. Repeated calls run against a warm graph, while each repository is analyzed once. The three selected application backends are limited samples; this report does not establish arbitrary-project scale or accuracy. Use the separately labeled [real-app benchmark](real-app-benchmark.md) for task correctness and unresolved graph questions.

The third-app workflow measures all six labeled primitives and requires observed witnesses or scoped negatives for its selected controls. It verifies the frozen source hashes and records the label-review hash, translation units, inferred/unresolved call counts, dependency mode and dispatch-refinement diagnostics. MCP call counts cover the whole analyzed graph; the real-app benchmark separately counts only selected application calls. Full dependency mode loads dependencies only for PetClinic/Flaskr; the third app stays source-only. See the [real-app scope and measured comparison](real-app-benchmark.md).
