#!/usr/bin/env python3
"""Exercise real MCP stdio using benign navigation fixtures and optional pinned OSS roots."""
import argparse
import importlib.util
import json
from pathlib import Path

# Reuse the repository's stdio transport, without executing its benchmark main.
SPEC = importlib.util.spec_from_file_location('mcp_workload', Path(__file__).resolve().parents[1] / 'benchmark-mcp-workload.py')
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--launcher', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True, help='Private output directory')
    p.add_argument('--gson', type=Path)
    p.add_argument('--click', type=Path)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    client = MOD.McpClient(args.launcher.resolve(), args.output / 'server.stderr')
    evidence = []
    def call(name, arguments, expected=None):
        result, timing = client.tool(name, arguments)
        if expected:
            assert result['assessment']['outcome'] == expected, (name, result)
        evidence.append({'tool': name, 'result': result, 'wire': timing})
        return result
    try:
        init, _ = client.request('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {}, 'clientInfo': {'name': 'navigation-smoke', 'version': '1'}})
        client.notify('notifications/initialized')
        catalog, _ = client.request('tools/list', {})
        assert 'reason_analyze_project' in [x['name'] for x in catalog['tools']]
        (args.output / 'catalog.json').write_text(json.dumps(catalog, indent=2))
        fixture = Path(__file__).resolve().parents[2] / 'src/test/resources/fixtures/agent-navigation'
        index = call('reason_analyze_project', {'path': str(fixture), 'languages': ['java']})
        assert index['status'] == 'ok' and index['filesAnalyzed'] == 3
        for target, expected in [('demo.Sink.finish', 'witnessed_path'), ('demo.Sink.unrelated', 'no_path_in_analyzed_graph')]:
            call('reason_find_call_paths', {'sourceFunctionName': 'demo.Entry.render', 'targetFunctionName': target}, expected)
        call('reason_find_call_paths', {'sourceFunctionName': 'demo.Entry.width', 'targetFunctionName': 'demo.Sink.finish'}, 'no_path_in_analyzed_graph')
        call('reason_find_call_paths', {'sourceFunctionName': 'demo.Entry.render', 'targetFunctionName': 'demo.Sink.finish', 'maxDepth': 1}, 'unknown')
        if args.gson:
            index = call('reason_analyze_project', {'path': str(args.gson.resolve()), 'languages': ['java']})
            assert index['status'] == 'ok' and not index.get('sourceFilesWithoutGraph')
            call('reason_find_call_paths', {'sourceFunctionName': 'com.google.gson.internal.bind.MapTypeAdapterFactory.Adapter.write', 'targetFunctionName': 'com.google.gson.internal.bind.JsonTreeWriter.get', 'maxDepth': 12}, 'witnessed_path')
        if args.click:
            index = call('reason_analyze_project', {'path': str(args.click.resolve()), 'languages': ['python']})
            assert index['status'] == 'ok' and index['filesAnalyzed'] == 17
            for source, sl, target, tl, expected in [('core.py', 1839, 'core.py', 1255, 'unknown'), ('core.py', 1839, 'core.py', 1907, 'witnessed_path'), ('globals.py', 44, 'core.py', 1255, 'no_path_in_analyzed_graph')]:
                call('reason_find_call_paths', {'sourceFile': source, 'sourceLine': sl, 'targetFile': target, 'targetLine': tl, 'maxDepth': 12}, expected)
    finally:
        (args.output / 'evidence.json').write_text(json.dumps(evidence, indent=2) + '\n')
        client.close()
    print(json.dumps({'tools_advertised': len(catalog['tools']), 'tool_calls_succeeded': len(evidence), 'assessments': [e['result']['assessment']['outcome'] for e in evidence if 'assessment' in e['result']]}))

if __name__ == '__main__':
    main()
