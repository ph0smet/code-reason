# Prepared upstream issue: bodyless interface result routes survive resolved concrete overrides

Disposition: parked local reproduction and proposed improvement; not published. User instruction: do not open an upstream issue or PR independently; report this note at the end of the session for review. CPG's generic bodyless propagation may be intentional conservative behavior. Code-reason ships a guarded graph-scope refinement and does not claim an upstream soundness defect or wait for maintainer action.

Tested artifact: CPG 11.0.6, cpg-core SHA-256 `5b48324b45a9638977b6697cc708cae1b54841a004f8713945d019013fb08c1f`; Java 21. The selected source is [DispatchHandlers.java](../../src/test/resources/fixtures/hard-semantics/java/DispatchHandlers.java). Its fixed control is equivalent to:

```java
interface Encoder { String encode(String input); }
class FixedEncoder implements Encoder {
    public String encode(String input) { return "fixed"; }
}
class Example {
    static void fixed(String input) {
        Encoder encoder = new FixedEncoder();
        sink(encoder.encode(input));
    }
    static void sink(String command) { }
}
```

Observed: the call site invokes both `FixedEncoder.encode` and the bodyless `Encoder.encode` declaration. Default context/field-sensitive `dataFlow` accepts input-parameter -> call-result via generic bodyless propagation, although this concrete runtime control always returns a constant. The raw backend-only comparison (default + CDG/PDG, inferRecords=true) reproduces the parameter -> interface declaration -> call-result route. The pre-refinement production graph also exposed a function-summary argument/result shortcut; the local mitigation handles both forms and the report retains their edge metadata. CPG query witness extraction preserves the actual edges. Context sensitivity does not remove an abstract declaration included as a candidate at the same valid call site.

Reproduce the raw query and inspect its source/edge output with `./gradlew hardSemanticsBenchmark` using the normal JEP setup. `backendOnlyProbes` uses a direct `TranslationConfiguration`/`TranslationManager`, no code-reason summaries or dispatch refinement, and runs both default and explicitly bounded PointsToPass configurations. It records raw witnesses, edge metadata, queries/limits, graph artifact hash and source hashes. The positive branch in the same fixture can select a pass-through implementation and must retain that body route.

Potential upstream improvement: when all call candidates are concrete bodies or their overridden declarations, prefer the concrete bodies over the declaration's generic result routes. Preserve conservative propagation/uncertainty when only a declaration is available, a candidate is inferred, or unknown implementations are part of the chosen open-world semantics. Code-reason's narrow mitigation suppresses direct generic argument/result and abstract declaration/result routes only under this guard, retaining concrete and call-graph edges and disclosing its graph-scope assumption and revision. This is not a generic ban on unresolved-call inference.

Separate findings: code-reason's misuse of AST-descendant calls for invocation ownership and its list-summary alias escapes are local defects, fixed locally. The field-alias probes remain documented limitations with source-located unknowns. The earlier inferred-return comparison/disposition is documented separately and is unchanged by this issue draft.
