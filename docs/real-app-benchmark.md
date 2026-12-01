# Pinned application task benchmark

`realAppBenchmark` analyzes three independent application source trees at exact revisions:

| Application | Revision | Selected source | Labels |
| --- | --- | --- | ---: |
| [Spring PetClinic](https://github.com/spring-projects/spring-petclinic) | `6b2ad3e46f086bcafdb102314a605e837f582e1e` | `src/main/java`, 30 Java files | 12 |
| [Flaskr](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e/examples/tutorial/flaskr) | `49943b5a94413a530761350f04e896f76e8d620e` | `examples/tutorial/flaskr`, 4 Python files | 17 |
| [FastAPI full-stack application](https://github.com/fastapi/full-stack-fastapi-template/tree/f8c6c147b12bb1c4d3253cc1b06f8b5ef81b10dd/backend/app) | `f8c6c147b12bb1c4d3253cc1b06f8b5ef81b10dd` | `backend/app`, 25 Python files | 17 |

The [46-label manifest](../src/test/resources/benchmark/real-app-tasks.json) preserves the original 27 PetClinic/Flaskr questions, the two password/hash controls added with dependency modeling, and all 17 third-app labels. Labels come from source review separately from analyzer output. The [third-app frozen review](../src/test/resources/benchmark/fullstack-label-review.json) was written before its first code-reason run and retains the exact labels and all 25 source hashes. Both the task and MCP workload reject stale revisions or changed reviewed source; the task also rejects label drift or missing translation units. Upstream application source stays in ignored sparse checkouts rather than being copied into this repository.

```sh
bash scripts/fetch-real-app-benchmarks.sh
PYTHONPATH="$site_packages" JEP_LIBRARY_PATH="$site_packages/jep" ./gradlew realAppBenchmark --no-daemon
```

Use the [JEP setup](benchmark.md#run-locally). `-PrealAppBenchmarkRoot=/path/to/checkouts` selects a parent containing `petclinic`, `flask`, and `fullstack` at the pinned revisions. CI runs the task and the [MCP stdio workload](mcp-workload-benchmark.md), uploading JSON and Markdown. The [build-aware comparison](dependency-context.md) adds PetClinic's exported Java classpath and Flaskr's pinned installed environment. The third app remains source-only in both runs; Flaskr's environment is not applied to it. The server never installs dependencies or runs the applications.

Use a **Python 3.14 JEP bridge** for this frozen three-app set. FastAPI's `api/deps.py:36` uses [PEP 758 multi-exception syntax](https://peps.python.org/pep-0758/), which the host Python 3.12 AST parser rejects. The source-coverage guard reproduced that missing module on Linux and locally with a separate 3.12 bridge. CI uses 3.14 and retains the all-source guard; source and labels are unchanged. In general, the bridge interpreter's grammar must support the analyzed source, independently of the environment whose dependency sources are loaded.

The labels cover HTTP handler/method classification, direct invocations, bounded slices/paths, selected argument data flow, and faithful evidence chains. Direct-call scoring uses the same nearest-function ownership as the production tools. Missing/ambiguous endpoints and unwitnessed queries with relevant gaps or exhausted answer-affecting limits are `unresolved`. A scoped graph negative counts as TN under its returned assumptions, not proof of runtime impossibility. Source-only covered labels are regression gates; dependency mode preserves positives and rejects labeled FN/FP regressions while permitting explicit unknown negatives. CI also requires the actual versioned Werkzeug witness and its SQL-text negative control.

## Third-app scope and measured outcomes

The FastAPI backend contains account registration, authentication helpers, item CRUD, models, configuration and migrations. Its independent labels include:

- Signup and item handler classification; a password helper is a non-entrypoint control.
- Signup's direct CRUD call and two-hop password-helper path, plus unrelated token-helper controls.
- Item ID to lookup argument 1, with the constant model argument 0 as a negative control.
- Signup body through model validation to the CRUD argument, with an evidence witness.
- Separate pagination `skip` and `limit` arguments, with `skip` to the limit argument as a negative control.

The first run retained three unknown negatives because code-reason mistook SQLModel `session.exec(...)` for builtin Python code execution. The [focused fix and builtin/shadowing controls](hard-semantics.md) corrected that heuristic; all 17 source labels stayed unchanged. Dynamic global API prefixes, dependency-injection completeness, ORM execution semantics, authorization, and whole-application security are outside these labels. Entry labels assert handler/method presence rather than the settings-dependent global route prefix. Source-only external propagation can depend on CPG models whose library versions are unverified; model references and assumptions remain visible.

A local Java 21.0.10 / Python 3.14 / CPG 11.0.6 source-only run produced:

| Application | Nodes | App calls concrete / inferred / no target | Recognized HTTP handlers | TP / scoped TN / unknown |
| --- | ---: | --- | ---: | --- |
| PetClinic | 2,884 | 84 / 170 / 20 | 17 | 7 / 5 / 0 |
| Flaskr | 870 | 13 / 34 / 40 | 8 | 8 / 9 / 0 |
| FastAPI full-stack | 4,127 | 45 / 232 / 154 | 23 | 11 / 6 / 0 |

The combined source-only result is **26 TP / 20 scoped TN**, with no labeled FP/FN. The third app's warm in-process analysis observation was 423.7 ms. A separate five-sample MCP run measured its analysis at 435.6 ms / 5,738 response bytes; item-ID data flow at median 5.8 ms / 16,223 bytes; the model-argument negative at 5.4 ms / 15,304 bytes; and the pagination negative at 5.9 ms / 21,480 bytes. These are local observations, not population latency or accuracy estimates. Existing dependency-context questions still retain two explicit Flaskr negative call-graph unknowns at the configured limits; the third app does not turn them green.

The report records analysis latency and per-task query latency, `assessmentBytes`, CPG artifact hash, graph resolution, return-type diagnostics, translation units, model/dependency provenance, label-review hash and observed post-analysis heap. Heap is not peak RSS. MCP artifacts add full request/response bytes and serial sample distributions. JSON artifacts for each exact CI commit are the cross-host record; Linux/Python 3.14 need not produce identical timings. These three selected applications and the curated/OWASP samples do not establish arbitrary-project completeness.
