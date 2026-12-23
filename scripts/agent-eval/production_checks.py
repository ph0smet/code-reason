#!/usr/bin/env python3
"""Pinned root-selection diagnostics through the actual stdio entrypoint."""
import argparse
import json
from pathlib import Path
from mcp_smoke import MOD


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--launcher', type=Path, required=True)
    p.add_argument('--production', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    client = MOD.McpClient(args.launcher.resolve(), args.output / 'server.stderr')
    records = []
    def call(name, arguments, expected_error=False):
        try:
            result, measurement = client.tool(name, arguments)
            records.append({'tool': name, 'arguments': arguments, 'result': result, 'wire': measurement})
            assert not expected_error, 'Expected an actionable preflight rejection'
            return result
        except RuntimeError as error:
            records.append({'tool': name, 'arguments': arguments, 'error': str(error)})
            if not expected_error:
                raise
            return str(error)
    fixture = Path(__file__).resolve().parents[2] / 'src/test/resources/fixtures/agent-navigation'
    gson = args.production.resolve() / 'gson'
    click = args.production.resolve() / 'click'
    try:
        client.request('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {}, 'clientInfo': {'name': 'production-preflight', 'version': '1'}})
        client.notify('notifications/initialized')
        client.request('tools/list', {})
        call('reason_analyze_project', {'path': str(fixture), 'languages': ['java']})
        before = call('reason_find_call_paths', {'sourceFunctionName': 'demo.Entry.render', 'targetFunctionName': 'demo.Sink.finish'})
        pre = call('reason_analyze_project', {'path': str(fixture / 'demo'), 'preflightOnly': True})
        assert any(n.startswith('JAVA_ROOT_TOO_DEEP') for n in pre['notes'])
        error = call('reason_analyze_project', {'path': str(fixture / 'demo')}, expected_error=True)
        assert 'JAVA_ROOT_TOO_DEEP' in error and 'returned an error' in error
        after = call('reason_find_call_paths', {'sourceFunctionName': 'demo.Entry.render', 'targetFunctionName': 'demo.Sink.finish'})
        assert before == after, 'Preflight and rejected selections must preserve the active graph and IDs'
        call('reason_analyze_project', {'path': str(gson), 'languages': ['java'], 'preflightOnly': True})
        call('reason_analyze_project', {'path': str(gson), 'languages': ['java'], 'includeNonProduction': True, 'preflightOnly': True})
        scoped = call('reason_analyze_project', {'path': str(gson), 'sourceRoots': ['gson/src/main/java'], 'languages': ['java']})
        assert scoped['filesAnalyzed'] == 86 and not scoped.get('sourceFilesWithoutGraph')
        path = call('reason_find_call_paths', {'sourceFunctionName': 'com.google.gson.internal.bind.MapTypeAdapterFactory.Adapter.write', 'targetFunctionName': 'com.google.gson.internal.bind.JsonTreeWriter.get', 'maxDepth': 12})
        assert path['assessment']['outcome'] == 'witnessed_path'
        assert any(e.get('resolution') == 'java_generic_final_method' for p in path['paths'] for e in p['edges'])
        for root in (click / 'src', click / 'src/click/core.py'):
            call('reason_analyze_project', {'path': str(root), 'languages': ['python']})
            path = call('reason_find_call_paths', {'sourceFile': 'core.py', 'sourceLine': 1839, 'targetFile': 'core.py', 'targetLine': 1255, 'maxDepth': 12})
            assert path['assessment']['outcome'] == 'unknown'
        # Reproduce the original broad-input failure without silently retrying it.
        error = call('reason_analyze_project', {'path': str(gson), 'languages': ['java'], 'includeNonProduction': True}, expected_error=True)
        assert 'Indexing failed' in error
    finally:
        (args.output / 'evidence.json').write_text(json.dumps(records, indent=2) + '\n')
        client.close()
    print(json.dumps({'requests': len(records), 'successful': sum('result' in r for r in records), 'expected_errors': sum('error' in r for r in records)}))

if __name__ == '__main__':
    main()
