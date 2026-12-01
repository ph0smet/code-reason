#!/usr/bin/env python3
"""Reproduce a limited independent analyzer comparison; findings are not a correctness oracle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semgrep", default="semgrep")
    parser.add_argument("--output", default="build/reports/hard-semantics/semgrep.json")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parent.parent
    fixtures = repo / "src/test/resources/fixtures/hard-semantics"
    version = subprocess.check_output([args.semgrep, "--version"], text=True).strip()
    if version != "1.187.0":
        raise SystemExit(f"Expected the comparison's pinned Semgrep 1.187.0, found {version}")
    cases = []
    with tempfile.TemporaryDirectory(prefix="code-reason-semgrep-") as directory:
        # Scan byte-identical copies outside src/test: Semgrep's default ignore patterns
        # otherwise skip repository test trees even with --no-git-ignore.
        selected = (Path(directory) / "fixtures").resolve()
        shutil.copytree(fixtures, selected)
        env = dict(os.environ, SEMGREP_SETTINGS_FILE=str(Path(directory) / "settings.yml"))
        env.pop("SEMGREP_APP_TOKEN", None)
        for mode in ("basic", "containers"):
            rule = repo / f"experiments/hard-semantics/semgrep-{mode}.yml"
            started = time.perf_counter()
            process = subprocess.run([
                args.semgrep, "scan", "--config", str(rule), "--metrics=off", "--disable-version-check",
                "--no-git-ignore", "--json", str(selected),
            ], env=env, cwd=directory, text=True, capture_output=True, check=True)
            elapsed = (time.perf_counter() - started) * 1000
            result = json.loads(process.stdout)
            if result.get("errors"):
                raise SystemExit(f"Semgrep parsing/rule errors: {result['errors']}")
            expected = {str(p.relative_to(selected)) for p in selected.rglob("*") if p.suffix in (".java", ".py")}
            scanned = {str(Path(p).resolve().relative_to(selected)) for p in result["paths"]["scanned"]}
            if scanned != expected:
                raise SystemExit(f"Incomplete independent scan: expected {expected}, scanned {scanned}")
            cases.append({
                "mode": mode, "ruleSha256": hashlib.sha256(rule.read_bytes()).hexdigest(),
                "wallMs": elapsed, "rawJsonBytes": len(process.stdout.encode()),
                "filesScanned": len(result["paths"]["scanned"]), "errors": result.get("errors", []),
                "findings": [{"file": str(Path(hit["path"]).resolve().relative_to(selected)),
                              "line": hit["start"]["line"], "rule": hit["check_id"].split(".")[-1]}
                             for hit in result["results"]],
            })
    output = Path(args.output)
    if not output.is_absolute():
        output = repo / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        "schemaVersion": 1, "analyzer": "Semgrep CE default OSS scan", "version": version,
        "scope": "Focused parameter-to-selected-command-argument questions; no call-graph equivalence or general accuracy claim",
        "fixtures": {str(p.relative_to(fixtures)): hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in sorted(fixtures.rglob("*")) if p.suffix in (".java", ".py")},
        "comparisons": cases,
    }, indent=2) + "\n")
    print(f"Independent analyzer report: {output}")


if __name__ == "__main__":
    main()
