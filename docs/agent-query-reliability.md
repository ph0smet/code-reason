# Production roots and current CPG limits

The engine remains Fraunhofer CPG **11.0.6**. This change adds source-selection preflight, precise error reporting and navigation provenance. It adds no alternate analysis engine, scanner rule, or runtime execution claim.

## Source selection

`reason_analyze_project` now supports optional `preflightOnly`, `sourceRoots`, and `includeNonProduction`. Preflight parses Java package metadata, reports selected files/roots and conventional exclusions, and preserves the active analysis and IDs. An overly deep Java package directory is rejected before graph replacement with `JAVA_ROOT_TOO_DEEP` and a suggested parent. Explicit roots/files are honored; default descendant exclusions cover tests, examples, docs and generated directories, as well as existing build/environment exclusions. Language names and containment are validated. These defaults are conventions, not a claim that every repository uses those names; inspect the report.

Use `path` equal to a production root, or a repository path with one scoped `sourceRoots` entry. A single selected directory becomes the analysis top-level. Multiple modules can need explicit dependency source roots and a classpath; preflight warns rather than pretending build manifests supply dependency bodies. An actual indexing exception clears the old graph and reports the exception kind with next steps. Selection errors and preflight preserve the old graph. MCP errors now set `isError: true`; optional preflight booleans are also optional in the advertised schema.

The phase-1 diagnostic selected `demo` rather than the source directory above it. CPG lost a resolvable static edge at that top-level. Rejecting that selection avoids presenting the resulting scoped negative as useful evidence. This is a source-root/configuration issue; no navigation edge is fabricated to cover it.

## Gson 2.14.0

Pinned source: [`google/gson@3ff35d6269894901ab8006258395aafc4b9765cd`](https://github.com/google/gson/tree/3ff35d6269894901ab8006258395aafc4b9765cd). The production root is `gson/src/main/java` (86 Java files). The whole checkout selects 262 files with non-production sources included; default exclusions reduce that to 102, which still spans multiple modules. Prefer the explicit production root.

The broad 262-file input reproduces `UnsolvedSymbolException` (`Unsolved symbol : TypeAdapter`) through the real MCP launcher. Scoped production indexing succeeds with all 86 files represented, but the graph is partial (88 unresolved and 1,774 inferred-only calls in the observed build). The scoped write-to-tree query witnesses `MapTypeAdapterFactory.Adapter.write` → `TypeAdapter.toJsonTree` → `JsonTreeWriter.get` using the supplied narrow `java_generic_final_method` recovery on the first edge.

The workaround requires a uniquely declared public final one-parameter method, a parameterized field receiver, matching generic/argument types, a body, and no overload/hierarchy search. It preserves raw CPG invokes and DFG. Positive, unrelated-target, overload, virtual, reverse-direction, and provenance assertions remain in the regression. Witness assessments using such an edge say `cpg_call_graph_with_derived_navigation`; individual edges retain `resolution`. The already-filed [upstream issue #3178](https://github.com/Fraunhofer-AISEC/cpg/issues/3178) was checked read-only; it documents the same upstream behavior on 11.0.6 and upstream commit `64e8082`. No upstream issue was posted or edited by this work.

## Click 8.3.1: retained semantic limitation

Pinned source: [`pallets/click@1d038f270701498433cb432f54db89f95f07a845`](https://github.com/pallets/click/tree/1d038f270701498433cb432f54db89f95f07a845). All 17 production Python files index. The observed graph is partial (500 unresolved and 933 inferred-only calls).

`Group.invoke` at `src/click/core.py:1839` resolves a command, constructs its context, and invokes `sub_ctx.command.invoke(sub_ctx)` at line 1873 (and the chain variant at 1904). `Command.invoke` at 1255 forwards its stored callback to `ctx.invoke` at 1269. `Context.invoke` at 768 handles command objects or callables and eventually calls `callback(*args, **kwargs)` at 824. Context stores the command at 295. Subclasses, callback values and context types can vary. Source reasoning describes these operations; an edge to an arbitrary selected callback cannot be soundly inferred from a shared method name.

The real MCP query from Group.invoke to Command.invoke remains **unknown**, with context dispatch among the relevant gaps. Direct Group.invoke → Group.resolve_command is witnessed; an unrelated `globals.push_context` → Command.invoke control has no path in the analyzed graph. Selecting `src/click`, its parent `src`, or only `core.py` does not repair the dynamic gap. This rules out the production-root change as a solution to this query.

The small [context-navigation reproduction](../src/test/resources/fixtures/python/context-navigation/dispatch.py) uses ordinary formatting callbacks. Its test builds raw CPG 11.0.6 with default Python passes before any Code Reason summary, verifies the missing context-field target, then verifies navigation preserves raw targets. Command and alternative implementation targets both remain unknown; callback invocation remains unknown; direct and constant controls pass. Thus this is an upstream field/callable-resolution limitation visible before wrappers, not evidence that the runtime call never occurs. No target-specific Click edge was added. The precise upstream implementation defect is not established by this reproduction.

## Verification and reproduction

Use the installed launcher, the pinned public source archives, and the existing JEP environment:

```sh
python3 scripts/agent-eval/mcp_smoke.py --launcher build/install/code-reason/bin/code-reason \
  --gson /public-sources/gson/gson/src/main/java --click /public-sources/click/src/click \
  --output /private/run-directory/smoke
python3 scripts/agent-eval/production_checks.py --launcher build/install/code-reason/bin/code-reason \
  --production /public-sources --output /private/run-directory/selection
```

Raw output is private. [Sanitized evidence](agent-evaluation/production-results.json) records counts, endpoint assessments, provenance and source/archive hashes. The final full Gradle suite passed **81 tests, zero failures/errors/skips**. The final MCP smoke run passed 11 calls; selection checks passed 12 calls plus two expected, correctly flagged errors. Earlier diagnostic runs are retained privately, including the pre-error-flag behavior. The full ordinary Gradle suite is required; optional scanner benchmark tasks are not part of this roadmap evaluation.
