# Scoped reachability results

Call paths and explicit data-flow traces return an `assessment`. Forward call slices can request one with a `targetFunctionName` (or target file + line / function ID). `reason_query_dataflow` accepts an optional `targetSelector` using the same selectors as its starting `selector`. Without an endpoint, a slice or walk remains a bounded exploration, with its existing completeness diagnostics.

The assessment answers the selected source-to-target question:

| `outcome` | Meaning |
| --- | --- |
| `witnessed_path` | An accepted path with observed graph edges connects these endpoints. This is a graph witness, not evidence that a runtime execution exists. |
| `no_path_in_analyzed_graph` | No path connects the endpoints in the analyzed graph, under the returned assumptions and without an exhausted answer-affecting budget. This does not establish runtime impossibility. |
| `unknown` | No accepted witness is available, and a target-relevant gap, query disagreement, or work limit prevents a scoped negative answer. |

`graph`, `sourceNodeIds`, `targetNodeId`, `witnessNodeIds`, `assumptions`, and `runtimeReachabilityProven: false` make the scope explicit. IDs identify the current analysis. The assessment does not evaluate exploitability or sanitization. A witnessed call path is a call-graph result; it is not a data-flow result. DFG endpoint queries include ordered `witnessNodes` and `witnessEdges` with observed-edge flags, summary labels and CPG provenance. Call paths retain call-site evidence; traces retain their full evidence steps.

## Relevant gaps and assumptions

`relevantGaps` and `incidentalGaps` retain source locations, reason codes and a `relevance` explanation. The legacy traversal's `stoppedAt` and a call query's `unresolvedCalls` remain diagnostics; their non-emptiness alone no longer determines an endpoint answer.

For a DFG question, code-reason computes a bounded **raw reverse cone** from the endpoint. A gap or suppressed inferred-context transition on this cone remains relevant. The raw cone deliberately includes edges rejected by the forward context guard; filtering the reverse cone could hide an uncertain bridge to the target. A missing body that may enter the selected target's function, a recognized unbounded dynamic call, or a visible callback candidate on the target cone also remains relevant. A bounded call query uses reverse call reachability and unresolved call names to identify target candidates. Function values passed to external calls are distinguished from callees of ordinary nested calls.

Calls outside these relationships are incidental **under the opaque-external-body assumption**: only current edges and summaries are followed; hidden callbacks and heap effects without a recognized boundary are outside the analyzed graph. This is an explicit scope restriction, not a proof that external code cannot invoke the target or affect its value. Reflective invocation, dynamic import/evaluation and calls through function parameters are conservative unknown frontiers. Recognized callback references are relevant to their candidate target, without making every unrelated target unknown. Dynamic constructs and aliasing are not generally complete.

The DFG walk honors CPG call-site push/pop contexts on existing edges and retains an inferred-caller fallback; it does not implement CPG's full field- and context-sensitive query semantics. Explicit traces require the default CPG context- and field-sensitive `dataFlow` query to supply an extractable path whose endpoints and consecutive edges are verified. A raw walk reaching the target without an accepted CPG query witness is `unknown`, with `CPG_QUERY_WITNESS_UNAVAILABLE`; no trace is fabricated.

## Work and compatibility

`budgets` report limits, used work and exhaustion for graph nodes, context states, edges, reverse cones, call depth, paths, and diagnostic records as applicable. `affectsAnswer` defaults to true. Dropping incidental diagnostic records is reported with `affectsAnswer: false`; it cannot change a complete scoped answer. A witness remains valid when enumeration of additional paths is truncated. Without a witness, an exhausted answer-affecting limit produces `unknown`.

Trace payloads accept `maxQueryWork` (default 20,000 CPG node visits, including the local retry; range 1–100,000) and `maxDiagnosticNodes` (default 5,000; range 1–10,000). These are traversal work limits, not wall-clock deadlines or a bound on parser construction time.

Existing call-path statuses remain `found`, `not_found`, and `incomplete`; explicit trace statuses remain `reachable`, `not_found`, and `incomplete`. Consumers should use `assessment.outcome` for the three-way contract. Endpoint DFG queries use that outcome as their top-level status. Untargeted slices and walks retain their prior statuses and diagnostics.

The pinned OWASP and real-app task reports serialize the endpoint assessments, their UTF-8 byte sizes, and per-task time. A negative label counted as TN after this change is a **scoped graph negative**, under its assessment's assumptions; it is not a general runtime-safety claim. No label is forced to become a negative: target-relevant inferred edges and exhausted limits can remain unresolved.

## Re-evaluation of the ten initial unknown tasks (PR #27 baseline)

A fresh local run against CPG 11.0.5 (core SHA-256 `9f9f617c2433c8b2299ce9036b184e03d46227c06f578fadd86d3e84d2335fd8`) re-evaluated all ten tasks that were unresolved on main `fd9f081`. Nine received scoped graph no-path answers; the Java cross-caller DFG task remains unknown. No underlying CPG edge was deleted to obtain these answers. They use the returned opaque-body assumptions, and do not establish runtime negatives. Counts and single-run times can vary across hosts.

| Task | Outcome | Relevant / incidental gaps | Query ms | Assessment bytes |
| --- | --- | ---: | ---: | ---: |
| `java-slice-unrelated-negative` | scoped no path | 0/12 | 82.31 | 4088 |
| `java-path-unrelated-negative` | scoped no path | 0/12 | 79.81 | 4011 |
| `java-dfg-unrelated-negative` | unknown | 2/100 | 34.14 | 24577 |
| `python-slice-unrelated-negative` | scoped no path | 0/12 | 29.94 | 3776 |
| `python-path-unrelated-negative` | scoped no path | 0/12 | 26.06 | 3700 |
| `python-dfg-unrelated-negative` | scoped no path | 0/4 | 7.42 | 2392 |
| `petclinic-page-not-last-name` | scoped no path | 0/37 | 4.88 | 14422 |
| `flask-slice-create-not-helper` | scoped no path | 0/7 | 3.36 | 4042 |
| `flask-path-create-not-helper` | scoped no path | 0/7 | 2.98 | 3892 |
| `flask-username-not-sql-text` | scoped no path | 0/8 | 1.19 | 4708 |

The Java DFG unknown includes the inferred `request.getHeader` at `BenchmarkTest00159.java:45` and a rejected inferred return into `BenchmarkTest01965.java:49` on the raw target cone. Its incidental diagnostics are capped at 100; that cap is reported separately and does not change the answer. The PetClinic page parameter has no graph path to the last-name argument under the current scope; unrelated repository-result and controller transitions remain in incidental diagnostics. Flaskr’s username reaches bound SQL values, while the query-text argument has a scoped no-path answer.

The five-sample local MCP run also exercised both Flaskr endpoints: the bound-values query returned a witnessed path (about 5.58 ms median, 12,536 response bytes), while the query-text query returned scoped no-path (about 5.14 ms, 10,189 bytes). These are illustrative local stdio observations, including serialization, and not steady-state or population latency estimates. CI publishes the same measurements for its host.

The [inferred-return investigation](cpg-inferred-returns.md) subsequently added call-site context handling and a context-depth budget. The outcome cohort is unchanged; graph-resolution counts and times in newer artifacts reflect the stricter walk. The table above records the result-contract introduction, not a permanent performance baseline.

Versioned library/collection evidence is listed in `modelsUsed` for actual witnesses; `modelsConsidered` records model references inspected in bounded cones. Dropping model-provenance diagnostics is reported as an answer-independent budget limit. Full dependency analysis can introduce additional source-located uncertainty and work limits; it does not guarantee every previously scoped negative remains a negative under the expanded graph. See [dependency context](dependency-context.md).

Focused callback ownership, bodyless dispatch and local alias frontiers are documented in [hard-semantics.md](hard-semantics.md). Their unknowns retain source sites and work limits; visible local aliases do not imply general heap completeness.
