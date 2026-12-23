# Held-out results and recommendation

**This evaluation found no answer-accuracy improvement and no voluntary MCP tool use.** All 36 planned attempts finished, with no timeouts, harness retries, failed shell commands or final abstentions. Every answer used source reasoning. The project skill was visibly read in 11 of its 12 runs; the remaining easy control went directly to `rg`. All four easy controls in every arm skipped indexing.

The frozen sample contains **12 questions: eight harder interprocedural/dispatch/value-flow/change-impact tasks and four easy controls**, evenly split between Commons CLI 1.10.0 (`04581158dbebe688518a6d384cf7b611a074ef7a`) and more-itertools 10.8.0 (`8c1a6ef241b51ff055e89219f050ccf4f15f37f6`). Each question had the same prompt and source snapshot in three fresh GPT-6 Sol Medium contexts. The preregistration was committed and pushed as `65da8f8` before any primary run. Engine revision: `98a0b5d`. See the [frozen protocol](README.md), [manifest](manifest.json), [source-verified labels](labels.json), and [all sanitized answers, grades and observed metrics](results.json).

## Matched results

| Observed metric | Vanilla | MCP, no cue | MCP + skill, no cue |
|---|---:|---:|---:|
| Completed attempts | 12/12 | 12/12 | 12/12 |
| Full required facts + citations | 10/12 | 10/12 | 10/12 |
| Required fact units | 32/34 | 32/34 | 32/34 |
| Hard full-score cases | 6/8 | 6/8 | 6/8 |
| Easy full-score cases | 4/4 | 4/4 | 4/4 |
| Actual MCP `tools/call` requests | 0 | 0 | 0 |
| Successful MCP tool calls | 0 | 0 | 0 |
| Client startup `tools/list` exchanges | 0 | 12 | 12 |
| Skill reads observed | 0 | 0 | 11 |
| Source-only answers | 12 | 12 | 12 |
| Answers using graph evidence / graph-to-source fallback | 0 / 0 | 0 / 0 | 0 / 0 |
| False-confidence cases / final abstentions | 0 / 0 | 0 / 0 | 0 / 0 |
| Timeouts / failed shell commands | 0 / 0 | 0 / 0 | 0 / 0 |
| Successful shell command events | 54 | 64 | 75 |
| Median elapsed seconds per attempt | 40.832 | 40.715 | 43.223 |
| Sum of attempt seconds (overlapping workers) | 484.725 | 492.796 | 547.766 |

The whole run window was approximately 776 seconds with at most two workers; the slowest attempt took 67.216 seconds against the frozen 180-second limit. These are local wall-clock observations, not isolated model inference latency.

The same two cases lose one frozen fact unit in every arm. J2 answers correctly explain all option-group outcomes but do not explicitly state that `handleOption` clones the option. P3 answers correctly explain cache restoration and rejected-key behavior but omit the additional missing-key/exhaustion detail in the frozen label. These are completeness deductions, not incorrect conclusions. Other facts and citations passed. The labels were not relaxed after observing this. Because the labels demand supporting details beyond the central question outcomes, interpret the strict 10/12 score alongside 32/34 fact coverage and the published answer text.

| Case | Category | Vanilla / MCP / Skill full-score result |
|---|---|---|
| J1 | Long-option matching and dispatch | pass / pass / pass |
| J2 | Required group state and repeat parses | omission / omission / omission |
| J3 | Cross-file number converter dispatch | pass / pass / pass |
| J4 | Option clone and values-list change impact | pass / pass / pass |
| J5 | Formatter width control | pass / pass / pass |
| J6 | Unlimited-values constant control | pass / pass / pass |
| P1 | Strict chunks through a recipes helper | pass / pass / pass |
| P2 | Nested iterator cache and out-of-order reads | pass / pass / pass |
| P3 | Bucket membership and cache state | omission / omission / omission |
| P4 | Batched callbacks and cleanup ordering | pass / pass / pass |
| P5 | Empty-input/default control | pass / pass / pass |
| P6 | Signature-default control | pass / pass / pass |

## Tokens and visibility

All attempts supplied CLI usage. These are the exact reported categories summed per arm; no separate tool-overhead token count or billing cost was available. Do not add cached/reasoning subcategories to other categories to invent a billable total.

| CLI-reported category | Vanilla | MCP, no cue | MCP + skill |
|---|---:|---:|---:|
| Input tokens | 525,846 | 593,771 | 669,894 |
| Cached input tokens | 450,134 | 517,264 | 582,153 |
| Cache-write input tokens | 0 | 0 | 0 |
| Output tokens | 9,405 | 9,696 | 11,993 |
| Reasoning output tokens | 847 | 723 | 1,454 |

Input totals include repeated context across model steps. These totals do not isolate MCP schemas, skill text or tool outputs. Shared prefix caching and local scheduling can affect timings; this sample does not support a causal cost or latency claim.

Each MCP-enabled run received a server catalog successfully, but initial model schema visibility remains **unobserved**. No explicit discovery event was visible in the sparse CLI stream; code-mode wrappers can hide nested catalog lookups, so the exact voluntary discovery count is **null**, not asserted zero. Actual `tools/call` wire counts are observable and were zero. Unique files-read totals, schema/result token overhead and dollar cost also remain null. Shell command events are a separate metric, not a proxy reported as files read.

All 24 MCP-enabled startups first attempted `server/discover`, which this SDK did not support, then successfully used `initialize` and `tools/list`. Those 24 protocol negotiation errors are preserved in results; they did not prevent catalog availability and are not excluded task attempts. There were no failed tool invocations because there were no model tool invocations. The separate [calibration](../calibration.md) records six optional-use trials and one explicitly prompted integration diagnostic, including its source-root mistake; they are not part of these 36 attempts.

## Recommendation and limits

Ship the project-local skill and preflight workflow as **optional evidence support**. The skill is discoverable and its skip behavior works; this experiment does not show that it causes agents to use MCP or improves their answers. For a task that actually needs a graph witness, explicitly request discovery, production-root preflight, an endpoint query and source citations. The [production checks](../../agent-query-reliability.md) demonstrate real scoped Gson/Click indexing, a provenance-labeled Gson witness, and honest Click uncertainty. Those transport/query checks establish capabilities separately from autonomous adoption.

Retain the narrow Java generic-final navigation recovery and its raw-CPG/derived-edge distinction. Keep the Click context/callback path unknown; source fallback is appropriate and runtime reachability is not proved. No new engine or target-specific callback edge was added.

The sample is a convenience sample with one observation per arm per case, no truly unanswerable controls, and author-assigned difficulty. A capable source-reading agent solved the central outcomes without a graph; these tasks do not establish a graph advantage. Labels were source-verified independently of graph output but grading was not blinded or performed by a second human. The same evaluator authored the labels and applied the frozen rubric. Familiar public repositories may have been in training data. No broad benefit, statistical significance, billing savings, or general abstention quality is claimed.

After all runs, every frozen input hash and all 36 working source snapshots were rechecked unchanged. The fetch script verified both public archive hashes and all 48 snapshot files. Raw events, wire traffic, SQLite state and machine paths remain outside git; only sanitized answers/metrics are published. Full ordinary Gradle validation remains **81 passed, 0 failed/errors/skipped**, with final real MCP checks of **11 successful smoke calls**, plus **12 selection-check successes and two expected `isError` responses**. The model benchmark makes no claim that it exercised those graph queries voluntarily.

Manual [per-case grades](grades.json) are post-run annotations against the frozen labels. Rebuild the aggregate from private run output with:

```sh
python3 scripts/agent-eval/report.py --manifest docs/agent-evaluation/heldout/manifest.json \
  --runs /private/run-directory/heldout/runs --grades docs/agent-evaluation/heldout/grades.json \
  --output /private/run-directory/results.json
```
