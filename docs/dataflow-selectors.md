# Precise data-flow selectors

`reason_query_dataflow` accepts a `selector` for its starting value and an optional `targetSelector` for an endpoint assessment. `reason_trace_taint_path` accepts `sourceSelector` and `sinkSelector`. A selector can identify a source-anchored node, a current-analysis CPG node, a declared function parameter, or one explicit call argument.

```json
{
  "sourceSelector": {
    "functionName": "com.acme.UserController.find",
    "parameterName": "userId"
  },
  "sinkSelector": {
    "file": "src/main/java/com/acme/UserDao.java",
    "line": 42,
    "callName": "executeQuery",
    "argumentIndex": 0
  }
}
```

The examples above are the arguments to `reason_trace_taint_path`. For a query, put either selector object under `selector` and choose `direction` and `maxNodes` as needed.

| Select | Fields |
| --- | --- |
| Source-backed node across reanalysis | `sourceAnchorId` from `reason_resolve_location`, a query result, or an ambiguity candidate. Use it by itself. |
| Exact node | `nodeId` from the current analysis. |
| Node at source location | `file` and `line`. This returns candidates if several nodes start on the line. |
| Function parameter | `parameterName` or zero-based `parameterIndex`, plus `functionName`, `functionId`, or declaration `file` and `line`. |
| Call argument | Zero-based `argumentIndex`, plus `callName`, `callId`, or call-site `file` and `line`. A receiver is not an explicit argument. |

Names may be fully qualified or simple. When a name or location matches several functions or calls, the tool returns a JSON object with `status: "ambiguous"`, `endpoint`, a bounded `candidates` list, `totalCandidates`, and `truncated`. Each candidate includes its current-analysis ID, source anchor when available, code, location, graph edge counts, and parameter or argument count where relevant. Select one by `functionId` or `callId`, or add a file and declaration or call-site line. Invalid or missing selections return structured `invalid` or `not_found` results with available parameter or argument positions when possible. CPG `nodeId`, `functionId`, and `callId` expire when `reason_analyze_project` runs again.

`sourceAnchorId` is a deterministic fingerprint of the CPG node's source file path, start and end coordinates, node type, and full source code. It survives reanalysis of unchanged source at the same checkout with the same CPG frontend. It changes after relevant source edits or path changes; it is not a durable identity across moved checkouts or CPG upgrades. Nodes without source locations have no anchor. If two nodes share the same fingerprint, selection returns structured `ambiguous` candidates rather than guessing; use a current-analysis `nodeId` for that case. A missing anchor returns `not_found`, so an agent can re-resolve the source location after edits.

The existing file/line and node-ID fields remain available. They now use the same structured resolution, including ambiguity responses. A trace can mix an exact selector on one endpoint with a legacy location on the other. `findingId` remains a shortcut for replaying a catalog scan finding and cannot be combined with explicit endpoints.

An argument selector chooses the value passed into a call, not the whole call node. For example, in `cursor.execute(query_text, bound_values)`, argument 0 is the SQL text and argument 1 is the bound-values tuple. The labeled benchmark's parameterized Python case has a data-flow path into argument 1 but no path into argument 0. Catalog scanning now checks the declared sink argument index, so this case is no longer reported. The precise trace still lets an agent verify which argument receives user data. As with all graph queries, an absent path describes the current CPG model and does not prove runtime impossibility.

The forward and backward `reason_query_dataflow` walks keep a separate state for each inferred-call context. They honor CPG call-site push/pop contexts, rejecting returns into a different call site even within the same function, with an inferred-caller fallback for unannotated edges. See the [versioned CPG investigation](cpg-inferred-returns.md). `inferredContextTransitionsSuppressed` counts these rejected transitions; up to 100 source-located gaps appear in `stoppedAt`, with `stoppedAtTruncated` when more exist. Untargeted exploration is `incomplete` when it has gaps or an answer-affecting work cutoff. With `targetSelector`, the [scoped result contract](query-results.md) separates relevant gaps from incidental diagnostics; their mere presence does not force an unknown answer. `reason_trace_taint_path` applies the same context check to a returned path and makes one bounded same-file retry when the first path is invalid. It returns `incomplete` with no fabricated steps if no context-faithful witness is found. These checks do not remove every possible imprecise DFG edge; the scanner also has separate branch, collection, and sanitizer rules.

Locations now use full source URI paths to distinguish application and dependency files with the same basename. Suffix selection remains supported and returns ambiguity when needed. `source-v2-*` anchors include that full path; re-resolve v1 anchors after upgrading. Model-dependent witnesses expose model IDs/revisions and checked library versions; see [dependency context](dependency-context.md).
