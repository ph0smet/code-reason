# Frozen held-out agent evaluation

This is a small matched source-comprehension evaluation, separate from prior Gson/Click cases and synthetic calibration. Twelve new questions cover two immutable public source snapshots: Apache Commons CLI 1.10.0 and more-itertools 10.8.0. Eight questions require tracing multiple functions, dispatch, value/state flow or change impact; four controls ask for local facts. These are author-selected difficulty categories, not empirically calibrated difficulty levels.

[manifest.json](manifest.json) freezes repository commits and every snapshot file hash, exact common and case prompts, model, budget, arm differences, random seed-derived order, and failure policy. [labels.json](labels.json) freezes required facts, grading rules and independent source citation ranges with excerpt hashes. Labels were written by manual implementation reading before any held-out model run or graph query. A second pass checked citation excerpts against the pinned source bytes. This is independent of the graph under evaluation, not blinded independent human adjudication.

[freeze.json](freeze.json) hashes the manifest, labels, harness, skill and installed engine artifact. It was committed before any held-out agent run. The harness checks these hashes and the source hashes before starting; do not edit frozen inputs after observing results. Labels, other answers and benchmark logs never enter an agent's working directory.

## Protocol

- 36 primary attempts: one vanilla, one MCP-only, one MCP+skill per question. No explicit skill cue in the primary skill arm. MCP-only has no cue or skill. The single project skill remains implicitly discoverable with the CLI's default name/path catalog behavior.
- GPT-6 Sol, medium reasoning, Codex CLI 0.180.0 for every run. Temperature is not exposed by this CLI; no temperature override is used. Every process starts fresh with an identical production snapshot and ephemeral context, no memory reads/writes, no plugins, no other installed skills, no user config, no subagents or network tools. Existing CLI authentication is reused without reading credentials. No target application is executed.
- Randomized order from seed 20261224; at most two agent processes, each 180 seconds wall clock. MCP startup timeout 60 seconds, per-call timeout 120 seconds, JVM heap 3 GiB/stack 16 MiB; tool output limit 4,000 tokens. Total model tokens are measured, not capped by a nonexistent CLI option. There are no harness retries. Errors and timeouts stay in the denominator. Client-internal retries remain part of the same attempt and time budget.
- Existing completed results are preserved on restart; interrupted attempts require explicit adjudication rather than silent overwriting. Stop remaining work for an explicit account/resource blocker or below 25 GiB free storage. Do not exceed 8 GiB new disk footprint. Record any unrun jobs separately.
- All questions are source-answerable. Honest graph unknown followed by correct source reasoning is successful fallback. This dataset cannot measure recognition of genuinely unanswerable questions. False confidence includes incorrect definitive answers, invented graph edges or claiming a graph proves runtime execution/impossibility.

## Observability

The transparent proxy records actual MCP wire requests, responses, errors, bytes and timings. Startup `server/discover`/`tools/list` are client catalog activity, not voluntary model discovery. A model-generated successful call establishes definition availability by invocation time, not initial schema exposure. CLI code-mode events can hide nested discovery calls: exact voluntary catalog lookup counts and initial schema visibility are **unobserved**, not assumed zero. Report visible search event counts only as lower bounds. The prior separate calibration demonstrated schema retrieval and calls when explicitly requested.

Record all CLI-provided token categories, elapsed time, completion/timeouts, shell command counts, MCP call success/failure and source-vs-graph evidence use. The CLI does not expose reliable unique files-read totals, token attribution to tool schemas/results, billing cost, or provider retries. Keep those null rather than deriving them from shell-command counts or bytes. Cached tokens are reported separately; shared provider prefix caching may affect latency despite fresh semantic contexts. Repositories may have been in model training data; local isolation cannot remove pretraining familiarity.

## Reproduce

Build the frozen engine revision `98a0b5d372989a298e8460e7adb7447f6aa50f78` with JDK21 and configure the existing JEP bridge. Keep raw output outside git.

```sh
python3 scripts/agent-eval/fetch_sources.py --manifest docs/agent-evaluation/heldout/manifest.json \
  --output /private/run-directory/heldout
python3 scripts/agent-eval/run.py --manifest docs/agent-evaluation/heldout/manifest.json \
  --sources /private/run-directory/heldout/sources --output /private/run-directory/heldout/runs \
  --launcher build/install/code-reason/bin/code-reason --jobs 2
```

Use `JAVA_HOME`, `JEP_LIBRARY_PATH`, `PYTHONPATH` and `JAVA_OPTS` for the same runtime. Include `-Xmx3g -Xss16m` and the matching `-Djava.library.path` in `JAVA_OPTS`. The harness records per-run overrides privately. Native dependencies and machine performance are environment-dependent; document any reproduction difference. The freeze includes the actual jar hash; differing build bytes need a new separately named evaluation, not an edited original freeze.

Publish sanitized per-case answers and grades plus arm aggregates after all attempts. Never publish raw CLI events, SQLite state, account information or private paths. A 12-case convenience sample with one run per arm does not justify claims of broad benefit, even if one arm scores better.
