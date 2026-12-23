# Agent integration calibration

These are integration/calibration observations, not the held-out OSS evaluation.
On 2026-12-24, Codex CLI 0.180.0 ran GPT-6 Sol with medium reasoning in fresh ephemeral contexts. Two benign Java questions (a three-file call chain and a literal-return easy control) each had vanilla, MCP-only, and MCP+skill arms. All six answered correctly with source citations. All six made **zero `tools/call` wire requests**. Both skill runs visibly read the project-local skill and chose source reading. The simple chain did not establish a need for graph setup.

Exact prompts/order are in [calibration-manifest.json](calibration-manifest.json); [calibration-results.json](calibration-results.json) contains sanitized answers, observed timings and every CLI-reported token category. The fixture is [agent-navigation](../../src/test/resources/fixtures/agent-navigation). Each MCP arm received a successful server `tools/list` response. This is server/client catalog availability, not proof that initial model input contained those definitions. Sparse `codex exec --json` code-mode events omit nested call arguments, so voluntary discovery counts and initial schema visibility remain unobserved. Shell command counts are recorded; actual unique files read and tool-token overhead cannot be recovered reliably from those counts. Cost is not available.

A separate explicitly prompted integration diagnostic uses [calibration-diagnostic.json](calibration-diagnostic.json). Its calls must not be counted as voluntary adoption. The [diagnostic result](calibration-diagnostic-result.json) records two successful MCP wire calls: analyze and find-call-paths, but the agent selected the `demo` package directory instead of its parent source root. That produced `no_path_in_analyzed_graph` with an unresolved `Formatter.format` call; the agent transparently used source evidence. The scripted check on the correct parent root produced a witness. This root-dependent difference is carried into phase 2. The model reported retrieved selector names and the actual call-site evidence. Definitions were available by invocation time; initial schema visibility and the exact number of catalog lookups remain unobserved.

## Transport and regression checks

`mcp_smoke.py` exercises the installed stdio launcher, not in-process mocks: initialize, tools/list (12 advertised tools), index (3 source files), and four endpoint queries. All five tool calls succeeded. The paths gave `witnessed_path`, two `no_path_in_analyzed_graph` controls, and `unknown` under a depth-one budget. An initial smoke assertion incorrectly expected an unrelated endpoint to be unknown due to `String.trim`; the returned assessment correctly classified that gap as incidental under the documented opaque-external assumption. The assertion was corrected to check that scoped semantics, and the explicit budget case tests unknown.

The offline Gradle suite passed 77 tests, zero failures/errors/skips. This includes the supplied Java generic-final navigation regression. Ruby/Psych validated the skill YAML and required frontmatter; the bundled Python validator could not start because PyYAML was absent. Actual skill loading was observed in both skill-arm runs.

Setup attempts are also retained privately: the initial sandboxed Gradle attempt failed on its existing cache lock; automatic review authorized the offline retry. The initial sandboxed CLI readiness attempt failed before a model turn because the app-server could not initialize. An automatically reviewed fresh readiness run then returned READY. No account error, task timeout, or primary calibration retry occurred. One skill-arm shell invocation used unsupported multi-file `nl` syntax; the agent recovered by reading files individually. The six primary calibration attempts are all included.

## Reproduce

Build `installDist`, configure JDK21 (and JEP for Python), and copy the fixture into a private `sources/fixture` directory. Run:

```sh
python3 scripts/agent-eval/run.py \
  --manifest docs/agent-evaluation/calibration-manifest.json \
  --sources /private/run-directory/sources \
  --output /private/run-directory/calibration \
  --launcher build/install/code-reason/bin/code-reason --jobs 2
```

The harness disables memories, plugins, bundled and global skills using per-run overrides; ignores user config; installs only the project skill in the skill arm; and makes no permanent configuration changes. Authentication remains with the existing CLI. Raw output stays private and contains machine paths. It never searches or reads existing Codex sessions. Each run's SQLite state lives in its own output directory. Stop/restart refuses to overwrite an interrupted attempt; existing completed results are reused, not rerun.
