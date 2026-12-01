# Focused hard-semantics evaluation

The [eight Java/Python fixtures](../src/test/resources/fixtures/hard-semantics) exercise request encoding through an interface, deferred work, configured plugins, and shared command state. Source expectations include feasible flows, constant controls, and external behavior that needs a model. These cases do not establish general dispatch, callback, reflection, or heap support. No sink executes an operating-system command.

Run with the usual JEP environment:

```sh
./gradlew build hardSemanticsBenchmark --no-daemon
```

The default build includes regressions for both DFG directions, CPG trace agreement, source-located gaps, invocation ownership, and independent controls. `hardSemanticsBenchmark` emits `build/reports/hard-semantics/results.json`; CI runs and uploads it. The report records source/CPG hashes, graph resolution, analysis/query time, assessment bytes, model references, work budgets, and raw CPG-only comparisons. It is a focused evaluation, not an accuracy estimate over arbitrary applications.

## What changed

CPG's [`calls` shortcut traverses AST descendants and `callees` folds those calls](https://github.com/Fraunhofer-AISEC/cpg/blob/v11.0.6/cpg-core/src/main/kotlin/de/fraunhofer/aisec/cpg/graph/Extensions.kt). Code-reason previously treated that as invocation ownership. A call in a saved lambda therefore appeared as an immediate call from the enclosing function. Direct caller/callee tools, slices, and paths now use the nearest enclosing `Function`. Nested function bodies retain their own edges. This is a local API-use defect, not an upstream call-resolution claim.

Lambda arguments and direct local functional aliases identify callback candidates. Missing callback invocation is relevant to the selected callback/target cone, including an inferred synthetic method-reference wrapper with a matching target name. An unrelated callback no longer makes every target unknown. Java `Consumer.accept` and opaque queue scheduling remain source-located unknowns in these fixtures; Python's directly invoked function alias has an observed path. Saving a Java lambda without invoking it has scoped no-path. The Python list-storage example remains unknown because the append receiver's invocation semantics are opaque in this graph.

At the Java interface sites, CPG includes both concrete overrides and the bodyless interface declaration. Its generic argument/result edge and implicit parameter/declaration/result route previously bypassed the fixed-output implementation. `java-concrete-dispatch-refinement` revision 1 removes those bodyless result routes **only** when every candidate is a concrete body or a declaration overridden by every concrete candidate, with no inferred candidate. Concrete body routes remain. The fixed-output control becomes scoped no-path; the branch that can choose a pass-through implementation retains an observed body witness. The analysis reports removed edges and source sites; endpoint `modelsConsidered` and assumptions disclose the refinement. A caller-injected interface with no resolved implementation remains unknown when the requested target has a compatible override relation. A same-named unrelated static helper remains incidental; names alone do not turn a known declaration into unbounded dispatch.

Python append/index and Java list-index models are now revision 2. A direct local alias assignment is an escape from their single-name model: no summary is added beyond that point. This removes the demonstrated false paths after overwriting an element through an alias. It does not reconstruct element flow through aliases. Source-visible stores/mutations that can affect the selected read through direct local aliases produce `LOCAL_HEAP_ALIAS_EFFECT_NOT_MODELED` or `LOCAL_COLLECTION_ALIAS_EFFECT_NOT_MODELED`, with the write's file/line and a `local_alias_nodes` work budget. Forward, backward, and explicit trace queries agree. Distinct allocation/constant controls remain scoped negatives. The diagnostic relation unions direct aliases conservatively; reassignments and branches may therefore retain unknowns. Hidden/interprocedural aliases, arbitrary containers, concurrency, and full heap semantics remain outside this check.

Source-declared bodyless propagation is also identified as `cpg-declared-bodyless-propagation`, using the actual CPG version. A modeled graph dependence is not evidence that a particular runtime implementation returns its argument.

A source-reviewed FastAPI application probe also exposed Python `session.exec(statement)` being mistaken for builtin code execution. Only unqualified builtin-style `exec` or resolved `builtins.exec` remains a code-execution frontier; an ordinary member call or a resolved local function named `exec` is handled under the ordinary graph scope. The focused fixture retains both dynamic positives and unrelated-method/shadowing controls. This does not infer SQLModel query or authorization semantics.

## Focused outcomes

The 30 endpoint questions currently yield **3 witnessed paths, 9 scoped no-path results, and 18 unknowns**. Unknowns are retained rather than credited as safe negatives.

| Family | Observed result and explicit limit |
| --- | --- |
| Java interface dispatch | Pass-through branch witnessed; fixed-output control scoped no-path; caller-injected implementation target unknown. Unseen implementations remain outside the graph scope. |
| Python receiver alternatives | Pass-through branch witnessed; fixed-output control scoped no-path. This does not cover general monkey-patching or dynamic class construction. |
| Deferred callbacks | Nested lambda bodies no longer count as enclosing-function invocations. Opaque queues, method-reference invocation and Java functional-interface dispatch remain unknown. Direct Python function-alias invocation is witnessed. |
| Reflection/dynamic import | Both configured and literal Java reflection/Python `import_module` targets remain source-located unknown. Ordinary unrelated Java print is scoped no-path. No string-reflection interpreter was added. |
| Heap aliases | Same-object member write/read remains unknown with the selected write location; distinct allocation/constant controls are scoped no-path in both languages. |
| Collection aliases | Append-through-alias positives and overwrite-through-alias negatives remain unknown. Incorrect code-reason summary witnesses are removed; no general collection/points-to support is claimed. |

A local Java 21.0.10 / Python 3.14 run used CPG 11.0.6. Fixture graphs contained 51–151 nodes. The first Java analysis included roughly 5.6 s of cold setup; subsequent fixture analyses were roughly 24–105 ms. Individual path/walk observations were roughly 0.1–6.2 ms and assessment payloads roughly 1.5–4.5 KiB. These are single in-process observations, not MCP or population latency claims. Exact samples and report bytes are in the artifact; Linux reruns are not expected to have identical timing.

## Upstream and independent cross-checks

The report runs the same CPG production pass configuration without code-reason summaries/refinement. It also explicitly evaluates upstream [`PointsToPass`](https://github.com/Fraunhofer-AISEC/cpg/blob/v11.0.6/cpg-core/src/main/kotlin/de/fraunhofer/aisec/cpg/passes/PointsToPass.kt), bounded at 5 seconds/function and 100,000 state entries, with a 20,000-visit query limit. In these probes, neither mode resolves the selected Java/Python field-alias positive, and both retain the Java fixed-dispatch generic route. This is a configuration-specific observation, not a claim that CPG cannot represent heap facts. We do not enable the pass globally based on these examples. The parked [upstream issue draft](../experiments/hard-semantics/cpg-dispatch-summary-issue.md) records the dispatch reproduction and proposed refinement; it is a local note, not published. The user must review any upstream report before it is raised. The existing [inferred-return disposition](cpg-inferred-returns.md) is unchanged: those minimal default queries were correct and their confirmed raw-walk defect belonged to code-reason.

An independent **Semgrep CE 1.187.0** scan used source parameters and selected command arguments, with a second configuration adding explicit standard-list `add`/`append` propagators. The [rules and compact measured report](../experiments/hard-semantics/) retain source/rule hashes and all eight scanned files. The basic configuration yields 12 findings; explicit container propagation yields 14. Both miss the field/list-alias positives and flag the fixed-output dispatch controls. Container propagation also flags the two overwritten-list negatives. Thus the disagreement is documented rather than resolved by treating another analyzer as an oracle. Semgrep's [parameter-source and propagator semantics](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/advanced) explain the supplied rule assumptions; these are not equivalent interprocedural call-graph queries.

Reproduce in a separate temporary environment (no account or Pro engine is required):

```sh
uv venv /tmp/code-reason-semgrep --python 3.12
uv pip install --python /tmp/code-reason-semgrep/bin/python semgrep==1.187.0
python3 scripts/cross-check-hard-semantics.py --semgrep /tmp/code-reason-semgrep/bin/semgrep
```

The script scans byte-identical temporary copies to avoid default test-tree exclusions and fails if any fixture is skipped or a parsing/rule error occurs. Telemetry is disabled. The second analyzer is an optional reproducible cross-check; the code-reason contract regressions and focused evaluation are required CI checks.
