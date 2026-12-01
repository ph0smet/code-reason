# Inferred-return investigation and disposition

The initial selected-app and OWASP evaluations exposed DFG walks that could enter a shared inferred library function from one caller and return into a different caller. This investigation distinguishes the raw graph representation, the CPG query, witness extraction, and code-reason's walk.

The [standalone reproduction](../experiments/cpg-inferred-returns) uses small Java/Python fixtures with positive and constant-call controls. Its Gradle project depends directly on CPG; code-reason's summaries and filters are absent. [The comparison script](../scripts/compare-cpg-inferred-returns.sh) runs immutable Maven releases 11.0.5 and 11.0.6 and writes source hashes, jar hashes, raw edge/context records, query witnesses, times, and bytes. The [11.0.6 release](https://github.com/Fraunhofer-AISEC/cpg/releases/tag/v11.0.6) was the newer stable release when checked on 2026-12-01.

## Observations on both releases

| Java and Python question | Raw graph path | Default CPG query | Positive witness extraction |
| --- | --- | --- | --- |
| Input parameter → its own decode call | yes | true | observed edges, correct endpoints |
| Input parameter → unrelated caller's constant decode | yes | false | no positive path |
| Input parameter → first decode in repeated-call function | yes | true | observed edges, correct endpoints |
| Input parameter → second, constant decode in the same function | yes | false | no positive path |

For example, Java's raw cross-caller path enters an inferred `URLDecoder.decode` parameter with `CallingContextIn` at line 5 and leaves the inferred method with `CallingContextOut` at line 14. The repeated-call path enters at line 9 and exits at line 10. Python has the same structure: entry at line 5 versus exit at line 9, and entry at line 13 versus exit at line 14. These are mismatched call sites. Raw BFS ignores the annotations; the default CPG query honors them. The extracted positive lists contain nodes interleaved with edge objects in the query tree; selecting the Node values preserves the actual endpoints and observed edges in these cases.

This is consistent with the upstream [context-tagged DFG representation](https://github.com/Fraunhofer-AISEC/cpg/blob/v11.0.5/cpg-core/src/main/kotlin/de/fraunhofer/aisec/cpg/graph/edges/flows/Dataflow.kt) and [context-sensitive traversal](https://github.com/Fraunhofer-AISEC/cpg/blob/v11.0.5/cpg-core/src/main/kotlin/de/fraunhofer/aisec/cpg/graph/AnalysisConfiguration.kt). The [default data-flow query](https://github.com/Fraunhofer-AISEC/cpg/blob/v11.0.5/cpg-analysis/src/main/kotlin/de/fraunhofer/aisec/cpg/query/FlowQueries.kt) already enables context and field sensitivity. Enabling those flags again, or globally disabling inferred library flow, would not address code-reason's raw-walk behavior.

## Ownership and shipped mitigation

The reproductions establish a code-reason defect: its previous guard remembered the caller function, so it rejected unrelated functions but allowed a return into the wrong call site within the same function. The new Java and Python regressions both fail on that old implementation and pass with the fix. No CPG dependency update is needed to obtain the corrected behavior.

The bounded DFG walk now follows **edges** and reuses CPG's public direction-aware `callStackOps`. Each work item carries an immutable call stack. Pops must match the pushed call expression by identity; backward walks apply the corresponding reverse operations. Starting partway through a flow retains CPG's permissive empty-stack convention. The previous caller-level inferred guard remains a conservative fallback for unannotated edges. A 64-call context-depth limit is reported as a budget and source-located gap; it cannot become a negative proof. Witnesses retain the actual selected edges, including when several edges connect the same nodes.

Rejected returns remain visible as `INFERRED_CALL_CONTEXT_MISMATCH` diagnostics (the legacy counter `inferredContextTransitionsSuppressed` now includes edge-context rejections). With no accepted witness, a rejected transition on the raw target cone remains an explicit unknown under the [result contract](query-results.md). The Java OWASP negative therefore remains unknown. A positive observed path remains valid when unrelated candidates are rejected.

**Upstream disposition:** no upstream issue or PR is warranted for these reproductions: both pinned releases' default queries correctly reject the invalid returns, and the context metadata needed by a raw consumer is present. The defect and effective mitigation are in code-reason. CI retains the CPG-only reproduction so a future upstream query regression is detectable and can support a narrowly scoped report. This conclusion applies to these minimal cases; it does not establish that every CPG inference, context, or extraction case is correct. The old coarse guard remains defense in depth for larger graphs, and unresolved cases remain visible rather than being promoted to runtime impossibility.

## Reproducible local record

One local Java 21.0.10 / JEP 4.3.1 run produced the following reports. Both contain eight assertions (four positive and four negative); all passed. Timing is a single process observation, not a steady-state estimate.

| CPG | Core jar SHA-256 | Report UTF-8 bytes | Median of eight query observations (ms) |
| --- | --- | ---: | ---: |
| 11.0.5 | `9f9f617c2433c8b2299ce9036b184e03d46227c06f578fadd86d3e84d2335fd8` | 51693 | 0.200 |
| 11.0.6 | `5b48324b45a9638977b6697cc708cae1b54841a004f8713945d019013fb08c1f` | 51687 | 0.218 |

The full code-reason build passed 65 tests, including the two before/after call-site regressions. Curated and selected OWASP scanner verdicts remained unchanged. In the 112-case graph, the Java negative DFG walk fell from 249 reachable nodes in the PR #27 record to 43 with call-site filtering; it still reports unknown rather than asserting runtime absence. Python’s corresponding walk fell from 179 to 47 nodes and retains a scoped graph negative. These resolution counts are diagnostics for the pinned graphs, not an accuracy rate. CI artifacts are authoritative for each commit.
