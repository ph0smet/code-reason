# Code Reason with coding agents

The repository skill is [code-reason-source-navigation](../.agents/skills/code-reason-source-navigation/SKILL.md). Use it for Java/Python cross-file call chains, dispatch questions, change impact and value flow. A literal, default, or local branch usually needs only source reading. The skill explicitly permits skipping indexing and respects an opt-out such as “use source only; skip Code Reason.”

## Install in a project you control

Codex discovers `.agents/skills` from the working directory up to the repository root. This checkout already contains the skill. To use it in another checkout, copy the skill directory into that project's `.agents/skills/`. This is a project-local choice; no global skill or user configuration changes are necessary.

```sh
mkdir -p /path/to/project/.agents/skills
cp -R /path/to/code-reason/.agents/skills/code-reason-source-navigation \
  /path/to/project/.agents/skills/
```

Codex CLI 0.180.0 was used for the accompanying checks. Since 0.176, its default model catalog lists skill names and paths, omitting descriptions. A discriminating name matters. Automatic selection remains enabled; explicit invocation is `$code-reason-source-navigation`. See the current [skill conventions](https://learn.chatgpt.com/docs/build-skills) and [MCP setup](https://learn.chatgpt.com/docs/extend/mcp?surface=cli). Client versions and trusted-project requirements can differ.

Build the actual stdio server with JDK 21 and existing dependencies:

```sh
JAVA_HOME=/path/to/jdk21 ./gradlew --offline installDist
```

Offline builds require a populated Gradle cache. Python analysis additionally requires the existing JEP bridge and its matching Python runtime. Set `JEP_LIBRARY_PATH` to the directory containing its native library and `PYTHONPATH` to the parent containing the `jep` package. These describe the bridge, not the analyzed project's dependency environment. See [dependency context](dependency-context.md).

For a one-session setup, pass overrides to Codex instead of editing global configuration:

```sh
codex -c 'mcp_servers.code_reason.command="/absolute/path/to/code-reason/build/install/code-reason/bin/code-reason"' \
  -c 'mcp_servers.code_reason.args=["--stdio"]' \
  -c 'mcp_servers.code_reason.env.JAVA_HOME="/path/to/jdk21"' \
  -c 'mcp_servers.code_reason.enabled_tools=["reason_analyze_project","reason_find_callers","reason_find_callees","reason_slice_call_graph","reason_find_call_paths","reason_query_dataflow","reason_resolve_location"]'
```

Add the Python bridge environment settings for Python projects. Respect the client's trust/approval checks. The executable is an MCP server; it does not accept standalone `analyze` or `query` CLI commands. One server process holds one analysis; subsequent index calls replace it and invalidate node IDs.

## Repeatable workflow

1. Search build metadata and files to find production roots. For Gson, select `gson/src/main/java`; for Click, select `src/click`. Check paths and endpoint declarations before indexing. `reason_analyze_project` with `preflightOnly: true` reports source selection without replacing the active graph. `sourceRoots` selects directories relative to `path`; `includeNonProduction: true` opts into tests/examples/generated directories. An explicitly named root or file is included even if its name is normally excluded. Java roots belong above the package directories: choose the parent of `demo`, not `demo` itself. Avoid repository-wide tests, examples, generators and environments unless required by the question.
2. Discover Code Reason in the client's tool catalog. Inspect the current schemas. Server registration and `tools/list` alone establish server availability, not model-visible definitions or voluntary use.
3. Index once with `reason_analyze_project`, supplying the production root and language. Inspect `coverageStatus`, missing source graphs and unresolved/inferred calls; `status: ok` does not mean complete semantics.
4. Select exact functions by declaration file and line, qualified name, or current node ID. Use bounded caller/callee slices for impact and endpoint paths for call chains. Use `reason_resolve_location` and `reason_query_dataflow` for value flow. An ambiguous selector must be narrowed before drawing a conclusion.
5. Check call-site citations against source. Report `witnessed_path`, `no_path_in_analyzed_graph`, or `unknown` as scoped graph evidence. The first is not a runtime-execution proof; the second is not runtime impossibility. Follow relevant gaps with clearly identified source reasoning or abstention.

Edges with a `resolution` label are derived navigation evidence, including `java_generic_final_method`. They are not raw CPG invokes and do not establish argument or return data flow. Existing data-flow summaries also carry their own limits. Do not convert a call witness into a value-flow claim.

Example optional cue: “Use `$code-reason-source-navigation` if graph evidence would help explain this cross-file call chain; cite source and identify unresolved dispatch.” A stronger diagnostic (“discover the catalog, index this fixture, and run this path query”) tests integration, not voluntary adoption. Keep those measurements separate.

## Reproduce checks

```sh
python3 scripts/agent-eval/mcp_smoke.py \
  --launcher build/install/code-reason/bin/code-reason \
  --output /private/run-directory/stdio-check
```

This runs real `initialize`, `tools/list` and `tools/call` exchanges against benign Java fixtures. Raw results contain machine paths and must stay private. The [evaluation notes](agent-evaluation/calibration.md) distinguish transport checks from fresh agent calibration, including skip behavior and visibility limitations. No configuration is installed permanently by the harness.

The [frozen 12-question, three-arm evaluation](agent-evaluation/heldout/report.md) reports all 36 attempts, source-only behavior, token categories and visibility limits. It found no voluntary MCP calls or accuracy gain; use the integration evidence and those limits together when choosing this workflow.
