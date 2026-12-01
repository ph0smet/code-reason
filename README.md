# Program analysis for your coding agents.

[![CI](https://github.com/ph0smet/code-reason/actions/workflows/ci.yml/badge.svg)](https://github.com/ph0smet/code-reason/actions/workflows/ci.yml)

> *Instead of grep-and-guess, provide your agents program analysis capabilities with code-reason.*

**code-reason** is an MCP server that gives coding agents real program-analysis primitives like data-flow reachability, call-graph traversal, and evidence-chain construction, so they verify code behavior from ground truth instead of speculation.

## Why code-reason

Coding agents are good at reading code, but they struggle with whole-program questions:

- *Does user-controlled input actually reach this SQL call, or does sanitization cut the flow off?*
- *Who really invokes this function across the codebase?*
- *What is the complete evidence chain from source to sink?*

Without a code-analysis tool, the agent answers these by **manual grep-based tracing.** It can read code, but it can't actually trace data flow, walk a control graph, or verify that user input reaches a sink. Ask any modern coding agent how it traces taint without a tool, and the answer is some variant of *"I read files and follow string matches."*

That works for simple cases. The cracks show on anything non-trivial: aliased variables, inter-procedural flow, sanitization checks, framework-injected inputs. The agent still produces an answer, often with high confidence, but it's reading 6+ files to confirm a single chain, burning context on speculation, and silently missing flows it never thought to grep for. For security-sensitive work, a confident wrong answer is more dangerous than no answer at all, and that's exactly what grep-based tracing produces at scale.

code-reason gives the agent graph-backed evidence about selected code paths, with explicit limits when the analysis is incomplete. The graph is parsed once and queried repeatedly.

Where traditional SAST tools produce findings reports for humans to triage, code-reason exposes the underlying analysis primitives for an agent to drive its own investigation.

Built on [Fraunhofer AISEC's Code Property Graph](https://github.com/Fraunhofer-AISEC/cpg) for multi-language data-flow, control-flow, and taint analysis, and the [Kotlin MCP SDK](https://github.com/modelcontextprotocol/kotlin-sdk) to expose those capabilities as agent-callable tools.

## What you get

Current capabilities include:

- **Bounded call-graph queries** that report the functions and call sites reachable in the current CPG.
- **Compact structured answers, not file dumps.** A call-graph query returns reachable methods in JSON; the grep-and-read equivalent forces the agent to read 6+ files to confirm one chain.
- **One analysis pass per service, unlimited queries.** `reason_analyze_project` builds the CPG once; every other `reason_*` tool queries it cheaply.
- **Evidence when a path is found.** `reason_trace_taint_path` returns intermediate steps and code context for a CPG-confirmed data-flow path. Otherwise it reports that no path was found or that the analysis is incomplete.

## How it works

code-reason sits between the coding agent and a code property graph. The agent drives; code-reason answers.

```
   Coding agent (Claude Code, Cursor, ...)
              │  MCP over stdio
              ▼
       code-reason server
              │
              ▼
   Fraunhofer CPG (Java + Python frontends)
              │
              ▼
        Target codebase
```

A typical loop runs in three phases:

1. **Analyze.** The agent calls `reason_analyze_project`. CPG parses the target codebase into a multi-graph: abstract syntax, control flow, data flow, and evaluation order, all in one queryable structure.

2. **Query.** The agent calls one or more `reason_*` tools, each of which translates to a focused graph operation: taint propagation, call-graph traversal, data-flow reachability, evidence-chain construction.

3. **Reason.** Each tool returns a structured result (locations, paths, confidence, evidence). The agent combines those results with its own contextual reasoning and decides what to ask next.

The agent provides the *intent* and high-level reasoning; code-reason provides structured evidence from the current graph, including observed resolution limits.

Project analysis can use an exported Java build classpath or an existing Python environment, with exact dependency versions/hashes and [versioned model evidence](docs/dependency-context.md). Source-only mode remains available.

## Tools

code-reason exposes twelve MCP tools, grouped by purpose:

| Group | Tool | Purpose |
|---|---|---|
| Setup | `reason_analyze_project` | Parse a project into a code property graph |
| Navigation | `reason_find_entry_points` | Locate HTTP handlers, CLI entries, framework hooks |
| Navigation | `reason_find_callers` | "Who calls this function?" |
| Navigation | `reason_find_callees` | "What does this function call?" |
| Navigation | `reason_slice_call_graph` | Bounded transitive caller or callee slice with call-site evidence and truncation |
| Navigation | `reason_find_call_paths` | Bounded paths from detected entrypoints or a chosen function to a target |
| Navigation | `reason_resolve_location` | List CPG nodes at a source line so an agent can select an exact data-flow node |
| Data flow | `reason_query_dataflow` | Forward/backward reachability over the data-flow graph |
| Data flow | `reason_trace_taint_path` | Source-to-sink evidence chain when one exists in the current graph; explicit no-path and incomplete results otherwise |
| Catalog scan (convenience) | `reason_scan_injections` | Catalog-driven taint analysis (SQLi/XSS/command injection) |
| Catalog scan (convenience) | `reason_list_supported_checks` | Enumerate built-in vulnerability checks |
| Catalog scan (convenience) | `reason_get_finding_detail` | Description + remediation for a scan finding |

Data-flow queries accept a file and line, exact node ID, function parameter, or indexed call argument. Ambiguous selectors return structured candidate lists so an agent can choose the intended value. [Selector examples and limits](docs/dataflow-selectors.md) cover the syntax. Node IDs are valid only for the current analysis. Query results report truncation and recognized unresolved call dead ends; an absent path means no path was found in the current graph, not that runtime flow is impossible.

Call-graph queries accept a function name, declaration location, or current-analysis function ID. `reason_slice_call_graph` traverses callers or callees up to a chosen depth and function budget. `reason_find_call_paths` starts from detected entrypoints by default, or from a chosen source function. Both return call-site evidence, observed unresolved calls, and explicit truncation. Endpoint queries add a [scoped reachability assessment](docs/query-results.md): a witnessed path, no path in the analyzed graph under stated assumptions, or unknown with target-relevant gaps and work limits. Forward call slices accept an optional target; data-flow walks accept `targetSelector`. A call path shows possible invocation reachability; use the data-flow tools to ask whether a particular value flows along it.

The marquee value is the **navigation** and **data flow** primitives; the agent composes them to answer whole-program questions on its own. The **catalog scan** tools are a convenience baseline for quick first-pass triage; the agent's own reasoning over the primitives is what makes the difference on real codebases.

## Prerequisites

- JDK 21
- JEP 4.3.1 for Python analysis and the Python integration tests; see [benchmark setup](docs/benchmark.md#run-locally)

The build pulls the pinned Fraunhofer CPG 11.0.5 release from Maven Central. No sibling checkouts are required.

## Build

```
./gradlew installDist
```

The launcher lands at `build/install/code-reason/bin/code-reason`.

## Running tests

```
./gradlew test
```

Integration tests run the full pipeline against small Java and Python fixtures.

Framework handler detection and exact project overrides are described in [docs/entrypoints.md](docs/entrypoints.md).

For Java and Python correctness and latency measurements, run the curated [labeled benchmark](docs/benchmark.md), the revision-pinned [OWASP repository benchmark](docs/owasp-benchmark.md), and the [PetClinic, Flaskr and FastAPI task benchmark](docs/real-app-benchmark.md). The [MCP stdio workload](docs/mcp-workload-benchmark.md) also measures the installed server's analysis and query round trips, including response bytes. CI publishes the benchmark artifacts. Catalog scan findings should still be verified with the graph query tools.

`reason_scan_injections` returns at most 50 findings by default. Use `limit` (1-100) and `nextCursor` to page through results. Finding IDs remain stable across repeated analysis of the same checkout when source and sink coordinates and code are unchanged. The first page includes catalog match locations and unresolved or inferred call examples. `reason_trace_taint_path` includes a CPG edge record for each path step, with function-summary and inferred-node markers; its coverage and limitation fields distinguish observed graph evidence from unsupported behavior. CPG node IDs remain valid only for the current analysis; [source anchors](docs/dataflow-selectors.md) can select unchanged source-backed nodes after reanalysis. See [scan coverage and evidence](docs/scan-evidence.md) for the response fields and statuses.

## Claude Code setup

Add code-reason to your `.mcp.json` (project-scoped) or `~/.claude/.mcp.json` (global):

```json
{
  "mcpServers": {
    "code-reason": {
      "command": "/absolute/path/to/build/install/code-reason/bin/code-reason",
      "args": ["--stdio"]
    }
  }
}
```

Restart Claude Code; the `reason_*` tools will appear in its tool list.

## Example workflow

A typical agent-driven session, with primitives composing into evidence:

1. Agent calls `reason_analyze_project` to build the CPG.
2. Agent calls `reason_find_entry_points` to enumerate where external input enters the codebase.
3. For a suspicious entry point, agent uses `reason_find_callees` and `reason_query_dataflow` to map the downstream reach.
4. When the data reaches a sensitive call, agent calls `reason_trace_taint_path` for the full source-to-sink evidence chain.
5. Agent reasons about exploitability from the structured result and decides what to investigate next.

For quick first-pass triage, the agent can also call `reason_scan_injections` to surface candidate flows from the built-in catalog, then verify each one with `reason_trace_taint_path`.

## Supported languages

- Java
- Python

Additional CPG frontends (C/C++, Go, TypeScript, JVM, LLVM, Ruby) can be enabled by adding the corresponding `cpg-language-*` dependency in `build.gradle.kts`.

## Status

code-reason is v0.1.0: early, research-grade. CI runs on every push and pull request. The build pins CPG `11.0.5`; benchmark reports record the resolved CPG jar and SHA-256.

## License

Apache 2.0. See [`LICENSE`](./LICENSE).

## Acknowledgments

Built on [Fraunhofer AISEC's Code Property Graph](https://github.com/Fraunhofer-AISEC/cpg).

Focused dispatch, callback, reflection and alias evaluations, explicit unknowns, and the independent analyzer comparison are in [docs/hard-semantics.md](docs/hard-semantics.md).

The frozen three-application benchmark uses a Python 3.14 JEP bridge because the pinned FastAPI source uses 3.14 syntax; see [the source-version scope](docs/real-app-benchmark.md).
