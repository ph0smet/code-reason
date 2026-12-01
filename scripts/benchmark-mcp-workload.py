#!/usr/bin/env python3
"""Measure a small, repeatable agent-style workflow through the real MCP stdio server."""

import argparse
import hashlib
import json
import os
import queue
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "src/test/resources/benchmark/real-app-tasks.json"


class McpClient:
    def __init__(self, launcher: Path, log: Path):
        self.log = log.open("wb")
        self.process = subprocess.Popen(
            [str(launcher), "--stdio"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=self.log, env=os.environ.copy(),
        )
        self.lines = queue.Queue()
        self.next_id = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def request(self, method, params=None, timeout=180):
        self.next_id += 1
        identifier = self.next_id
        body = {"jsonrpc": "2.0", "id": identifier, "method": method}
        if params is not None:
            body["params"] = params
        raw = (json.dumps(body, separators=(",", ":")) + "\n").encode()
        started = time.perf_counter_ns()
        self.process.stdin.write(raw)
        self.process.stdin.flush()
        while True:
            try:
                line = self.lines.get(timeout=timeout)
            except queue.Empty as error:
                raise RuntimeError(f"MCP {method} timed out after {timeout}s; see {self.log.name}") from error
            if line is None:
                raise RuntimeError(f"MCP server exited during {method}; see {self.log.name}")
            try:
                response = json.loads(line)
            except json.JSONDecodeError as error:
                raise RuntimeError(f"Non-JSON MCP stdout during {method}: {line[:200]!r}") from error
            if response.get("id") != identifier:
                # Initialization may produce notifications; no concurrent requests are sent.
                if "id" not in response:
                    continue
                raise RuntimeError(f"Unexpected MCP response ID: {response.get('id')}")
            if "error" in response:
                raise RuntimeError(f"MCP {method} error: {response['error']}")
            return response["result"], {
                "wallMs": round((time.perf_counter_ns() - started) / 1_000_000, 3),
                "requestBytes": len(raw),
                "responseBytes": len(line),
            }

    def notify(self, method):
        raw = (json.dumps({"jsonrpc": "2.0", "method": method}, separators=(",", ":")) + "\n").encode()
        self.process.stdin.write(raw)
        self.process.stdin.flush()

    def tool(self, name, arguments):
        result, measurement = self.request(
            "tools/call", {"name": name, "arguments": arguments}
        )
        if result.get("isError"):
            raise RuntimeError(f"{name} returned an error: {result.get('content')}")
        content = result.get("content", [])
        if len(content) != 1 or content[0].get("type") != "text":
            raise RuntimeError(f"{name} returned unexpected content")
        text = content[0]["text"]
        measurement["contentBytes"] = len(text.encode())
        try:
            return json.loads(text), measurement
        except json.JSONDecodeError as error:
            raise RuntimeError(f"{name} returned non-JSON tool text: {text[:300]!r}") from error

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.log.close()


def revision(repo):
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def record(client, name, tool, arguments, repeats, expected_assessment=None):
    measurements = []
    outcome = None
    for _ in range(repeats):
        result, sample = client.tool(tool, arguments)
        measurements.append(sample)
        if isinstance(result, list):
            outcome = {"items": len(result),
                       "directCallees": sum(item.get("totalCallees", 0) for item in result)}
        else:
            outcome = {key: result[key] for key in (
                "status", "reachable", "totalEntryPoints", "totalCallees", "totalReachable",
                "truncated"
            ) if key in result}
            if "nodes" in result:
                outcome["nodes"] = len(result["nodes"])
            if "unresolvedCalls" in result:
                outcome["unresolvedCalls"] = len(result["unresolvedCalls"])
            if "paths" in result:
                outcome["paths"] = len(result["paths"])
            if "summary" in result:
                outcome["findings"] = result["summary"].get("totalFindings")
            assessment = result.get("assessment")
            if assessment:
                outcome["assessment"] = assessment["outcome"]
                outcome["relevantGaps"] = len(assessment["relevantGaps"])
                outcome["incidentalGaps"] = len(assessment["incidentalGaps"])
                outcome["exhaustedBudgets"] = [b["name"] for b in assessment["budgets"] if b["exhausted"]]
            if expected_assessment and (not assessment or assessment["outcome"] != expected_assessment):
                raise RuntimeError(f"{name} assessment differs from {expected_assessment}: {result}")
            if result.get("status") in ("ambiguous", "invalid", "not_found") and not assessment:
                raise RuntimeError(f"{name} selector did not resolve: {result}")
    return {"name": name, "tool": tool, "repeats": repeats, "samples": measurements,
            "medianMs": round(statistics.median(x["wallMs"] for x in measurements), 3),
            "minMs": min(x["wallMs"] for x in measurements),
            "maxMs": max(x["wallMs"] for x in measurements),
            "outcome": outcome}, result


def run(args):
    args.sources = args.sources.resolve()
    args.launcher = args.launcher.resolve()
    args.output = args.output.resolve()
    manifest = json.loads(MANIFEST.read_text())
    roots = {
        "petclinic": args.sources / "petclinic",
        "flask": args.sources / "flask",
        "fullstack": args.sources / "fullstack",
    }
    for name, repo in roots.items():
        expected = manifest[f"{name}Revision"]
        actual = revision(repo)
        if actual != expected:
            raise RuntimeError(f"{name} revision {actual} differs from pinned {expected}")
    review_path = ROOT / "src/test/resources/benchmark/fullstack-label-review.json"
    review = json.loads(review_path.read_text())
    if review["revision"] != manifest["fullstackRevision"]:
        raise RuntimeError("Third-app revision differs from the independent review")
    fullstack = roots["fullstack"] / "backend/app"
    actual_sources = {path.relative_to(fullstack).as_posix() for path in fullstack.rglob("*.py")}
    if actual_sources != set(review["sourceHashes"]):
        raise RuntimeError("Third-app source selection differs from the independent review")
    for path, expected_hash in review["sourceHashes"].items():
        if hashlib.sha256((fullstack / path).read_bytes()).hexdigest() != expected_hash:
            raise RuntimeError(f"Third-app reviewed source changed: {path}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter_ns()
    client = McpClient(args.launcher, args.output.with_suffix(".server.log"))
    try:
        initialized, handshake = client.request("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "code-reason-workload-benchmark", "version": "1"},
        })
        client.notify("notifications/initialized")
        tools, listing = client.request("tools/list", {})
        startup_and_handshake_ms = round((time.perf_counter_ns() - started) / 1_000_000, 3)
        available = {tool["name"] for tool in tools.get("tools", [])}
        required = {"reason_analyze_project", "reason_find_entry_points", "reason_find_callees",
                    "reason_slice_call_graph", "reason_find_call_paths", "reason_query_dataflow",
                    "reason_trace_taint_path", "reason_scan_injections", "reason_resolve_location"}
        if not required <= available:
            raise RuntimeError(f"Missing MCP tools: {sorted(required - available)}")

        reports = []
        pet = roots["petclinic"] / "src/main/java"
        flask = roots["flask"] / "examples/tutorial/flaskr"
        for name, source in (("petclinic", pet), ("flask", flask), ("fullstack", fullstack)):
            analysis_arguments = {"path": str(source)}
            if name == "petclinic" and args.java_classpath:
                analysis_arguments["dependencyContext"] = {"projectRoot": str(roots[name]), "javaClasspathFile": str(args.java_classpath.resolve())}
            if name == "flask" and args.python_environment:
                analysis_arguments["dependencyContext"] = {"projectRoot": str(source.parent), "pythonEnvironment": str(args.python_environment.resolve())}
            if name == "fullstack":
                # Use the actual Python package/build root; no third-app dependencies are loaded.
                analysis_arguments["dependencyContext"] = {"projectRoot": str(source.parent)}
            analyzed, analysis = client.tool("reason_analyze_project", analysis_arguments)
            if analyzed.get("status") != "ok":
                raise RuntimeError(f"{name} analysis failed: {analyzed}")
            if name == "fullstack" and (analyzed.get("sourceFilesWithoutGraph") or
                                         analyzed.get("filesAnalyzed") != len(review["sourceHashes"])):
                raise RuntimeError(f"Third-app source graph coverage changed: {analyzed}")
            steps = []
            def step(label, tool, arguments, expected_assessment=None):
                measurement, value = record(client, label, tool, arguments, args.repeats, expected_assessment)
                steps.append(measurement)
                return value

            discovered = step("discover HTTP handlers", "reason_find_entry_points", {"filter": "http"})
            if name == "petclinic":
                controller = "OwnerController.java"
                repository = "OwnerRepository.java"
                step("inspect handler callees", "reason_find_callees",
                     {"file": controller, "line": 94})
                step("slice handler calls", "reason_slice_call_graph",
                     {"functionName": "processFindForm", "file": controller, "line": 94,
                      "maxDepth": 3, "maxFunctions": 100})
                step("trace handler to repository", "reason_find_call_paths",
                     {"sourceFunctionName": "processFindForm", "sourceFile": controller,
                      "sourceLine": 94, "targetFunctionName": "findByLastNameStartingWith",
                      "targetFile": repository, "targetLine": 45, "maxDepth": 3})
                source_selector = {"file": controller, "line": 94,
                                   "functionName": "processFindForm", "parameterName": "page"}
                sink_selector = {"file": controller, "line": 107,
                                 "callName": "findPaginatedForOwnersLastName", "argumentIndex": 0}
                step("query request parameter flow", "reason_query_dataflow",
                     {"selector": source_selector, "targetSelector": sink_selector, "maxNodes": 500}, "witnessed_path")
                step("trace request parameter evidence", "reason_trace_taint_path",
                     {"sourceSelector": source_selector, "sinkSelector": sink_selector})
            elif name == "flask":
                matches = [entry for entry in discovered["entryPoints"]
                           if entry["functionName"].split(".")[-1] == "update" and entry["file"].endswith("/blog.py")]
                if len(matches) != 1:
                    raise RuntimeError(f"Flask update handler not uniquely discovered: {matches}")
                handler = matches[0]
                step("inspect handler callees", "reason_find_callees",
                     {"file": handler["file"], "line": handler["line"]})
                step("slice handler calls", "reason_slice_call_graph",
                     {"functionId": handler["functionId"],
                      "maxDepth": 3, "maxFunctions": 100})
                step("trace handler to helper", "reason_find_call_paths",
                     {"sourceFunctionId": handler["functionId"], "targetFunctionName": "get_post",
                      "targetFile": str(source / "blog.py"), "targetLine": 28, "maxDepth": 3})
                resolved, resolver_measurement = client.tool(
                    "reason_resolve_location", {"file": "auth.py", "line": 54}
                )
                candidates = resolved.get("candidates", [])
                matching = [x for x in candidates if x.get("nodeType") == "Subscription" and
                            x.get("code") == 'request.form["username"]']
                if len(matching) != 1:
                    raise RuntimeError(f"Cannot locate labeled Flask form subscript: {resolved}")
                steps.append({"name": "resolve form source", "tool": "reason_resolve_location",
                              "repeats": 1, "samples": [resolver_measurement],
                              "medianMs": resolver_measurement["wallMs"],
                              "minMs": resolver_measurement["wallMs"],
                              "maxMs": resolver_measurement["wallMs"],
                              "outcome": {"candidates": len(candidates)}})
                source_anchor = matching[0].get("sourceAnchorId")
                if not source_anchor:
                    raise RuntimeError("Labeled Flask form subscript has no source anchor")
                source_selector = {"sourceAnchorId": source_anchor}
                sink_selector = {"file": "auth.py", "line": 66,
                                 "callName": "execute", "argumentIndex": 1}
                step("query form to SQL values", "reason_query_dataflow",
                     {"selector": source_selector, "targetSelector": sink_selector, "maxNodes": 500}, "witnessed_path")
                step("query form to SQL text", "reason_query_dataflow",
                     {"selector": source_selector, "targetSelector": {**sink_selector, "argumentIndex": 0},
                      "maxNodes": 500}, "no_path_in_analyzed_graph")
                step("trace form to SQL values", "reason_trace_taint_path",
                     {"sourceSelector": source_selector, "sinkSelector": sink_selector})
            else:
                def handler_in(file, function):
                    matches = [entry for entry in discovered["entryPoints"]
                               if entry["file"] == str(source / file) and
                               entry["functionName"].split(".")[-1] == function]
                    if len(matches) != 1:
                        raise RuntimeError(f"FastAPI handler not uniquely discovered: {file}/{function}: {matches}")
                    return matches[0]
                signup = handler_in("api/routes/users.py", "register_user")
                item = handler_in("api/routes/items.py", "read_item")
                users = handler_in("api/routes/users.py", "read_users")
                step("inspect signup callees", "reason_find_callees",
                     {"file": signup["file"], "line": signup["line"]})
                helper = {"targetFunctionName": "get_password_hash",
                          "targetFile": str(source / "core/security.py"), "targetLine": 35}
                step("slice signup to hash helper", "reason_slice_call_graph",
                     {"functionId": signup["functionId"], "maxDepth": 3, "maxFunctions": 100, **helper}, "witnessed_path")
                step("trace signup to hash helper", "reason_find_call_paths",
                     {"sourceFunctionId": signup["functionId"], "maxDepth": 3, **helper}, "witnessed_path")
                id_source = {"functionId": item["functionId"], "parameterName": "id"}
                id_target = {"file": str(source / "api/routes/items.py"), "line": 53,
                             "callName": "get", "argumentIndex": 1}
                step("query item id to lookup argument", "reason_query_dataflow",
                     {"selector": id_source, "targetSelector": id_target, "maxNodes": 2000}, "witnessed_path")
                step("query item id to model control", "reason_query_dataflow",
                     {"selector": id_source, "targetSelector": {**id_target, "argumentIndex": 0},
                      "maxNodes": 2000}, "no_path_in_analyzed_graph")
                step("trace item lookup evidence", "reason_trace_taint_path",
                     {"sourceSelector": id_source, "sinkSelector": id_target}, "witnessed_path")
                step("query signup body to create argument", "reason_query_dataflow",
                     {"selector": {"functionId": signup["functionId"], "parameterName": "user_in"},
                      "targetSelector": {"file": signup["file"], "line": 158,
                                         "callName": "create_user", "argumentIndex": 1},
                      "maxNodes": 2000}, "witnessed_path")
                step("query pagination parameter control", "reason_query_dataflow",
                     {"selector": {"functionId": users["functionId"], "parameterName": "skip"},
                      "targetSelector": {"file": users["file"], "line": 46,
                                         "callName": "limit", "argumentIndex": 0},
                      "maxNodes": 2000}, "no_path_in_analyzed_graph")
            if name != "fullstack":
                step("scan SQL injection catalog", "reason_scan_injections",
                     {"vulnClasses": ["sqli"], "limit": 10})
            reports.append({"repository": name, "revision": revision(roots[name]),
                            "analysis": analysis, "analysisOutcome": {
                                key: analyzed.get(key) for key in
                                ("filesAnalyzed", "totalNodes", "calls", "translationUnits", "inferredOnlyCalls", "unresolvedCalls",
                                 "coverageStatus", "sourceFilesWithoutGraph", "libraryModels", "javaDispatchRefinement")},
                            "dependencyMode": analyzed.get("dependencyContext", {}).get("mode"),
                            "labelReviewSha256": hashlib.sha256(review_path.read_bytes()).hexdigest() if name == "fullstack" else None,
                            "steps": steps})

        report = {
            "schemaVersion": 1, "transport": "MCP stdio JSON-RPC", "repeatsPerQuery": args.repeats,
            "protocolVersion": initialized.get("protocolVersion"),
            "startupAndHandshakeMs": startup_and_handshake_ms,
            "initialize": handshake, "listTools": listing,
            "repositories": reports,
        }
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        markdown = ["# MCP agent-style workload", "",
                    "Measured via a local stdio client and the installed application launcher.",
                    "Each query runs serially after one analysis per repository. Timings include JSON-RPC",
                    "transport and serialization; they exclude agent thinking and network latency.",
                    "Raw UTF-8 bytes are not token counts. No accuracy claim follows from timings.", "",
                    f"Startup, initialization, and tool listing: {startup_and_handshake_ms:.3f} ms.", "",
                    "| Repository | Step | Median ms | Min–max ms | Median response bytes |", "|---|---|---:|---:|---:|"]
        for repository in reports:
            name = repository["repository"]
            analysis = repository["analysis"]
            markdown.append(f"| {name} | analyze | {analysis['wallMs']:.3f} | — | {analysis['responseBytes']} |")
            for item in repository["steps"]:
                median_bytes = int(statistics.median(s["responseBytes"] for s in item["samples"]))
                markdown.append(f"| {name} | {item['name']} | {item['medianMs']:.3f} | "
                                f"{item['minMs']:.3f}–{item['maxMs']:.3f} | {median_bytes} |")
        args.output.with_suffix(".md").write_text("\n".join(markdown) + "\n")
        print(f"MCP workload report: {args.output}")
    finally:
        client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=ROOT / "build/real-app-benchmarks")
    parser.add_argument("--launcher", type=Path,
                        default=ROOT / "build/install/code-reason/bin/code-reason")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "build/reports/mcp-workload/results.json")
    parser.add_argument("--java-classpath", type=Path)
    parser.add_argument("--python-environment", type=Path)
    parser.add_argument("--repeats", type=int, default=5)
    arguments = parser.parse_args()
    if arguments.repeats < 1 or arguments.repeats > 20:
        parser.error("--repeats must be 1..20")
    try:
        run(arguments)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as failure:
        print(f"MCP workload failed: {failure}", file=sys.stderr)
        sys.exit(1)
