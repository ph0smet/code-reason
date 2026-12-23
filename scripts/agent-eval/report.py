#!/usr/bin/env python3
"""Publish sanitized observed results and frozen-rule manual grades, never raw logs.

Grades are separate post-run annotations, not edits to the frozen labels.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import statistics


def read_rows(path):
    if not path.exists():
        return []
    output = []
    for line in path.read_text().splitlines():
        try:
            output.append(json.loads(line))
        except ValueError:
            continue
    return output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runs', type=Path, required=True)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--grades', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    manifest = json.loads(a.manifest.read_text())
    labels = json.loads((a.manifest.parent / 'labels.json').read_text())
    grades = json.loads(a.grades.read_text())
    counts = {c['id']: len(c['required_facts']) for c in labels['cases']}
    results = []
    for job in manifest['order']:
        key = job['case'] + '-' + job['arm']
        folder = a.runs / key
        if not (folder / 'result.json').exists():
            results.append({'case': job['case'], 'arm': job['arm'], 'not_run_or_interrupted': True})
            continue
        result = json.loads((folder / 'result.json').read_text())
        # Replace known workspace paths; any unexpected absolute path is rejected below.
        answer = result.get('answer')
        if answer:
            answer = answer.replace(str(folder.resolve() / 'work') + '/', '')
            answer = answer.replace(str(folder.resolve() / 'work'), '<snapshot>')
            result['answer'] = answer
        result['difficulty'] = next(c['difficulty'] for c in manifest['cases'] if c['id'] == job['case'])
        events = read_rows(folder / 'events.jsonl')
        result['shell_command_failures'] = sum(r.get('type') == 'item.completed' and r.get('item', {}).get('type') == 'command_execution' and r['item'].get('exit_code', 0) != 0 for r in events)
        wires = read_rows(folder / 'wire.jsonl')
        result['protocol_error_responses'] = dict(collections.Counter(r.get('method') for r in wires if r['direction'] == 'response' and 'error' in r['message']))
        requests = {r['message'].get('id'): r for r in wires if r['direction'] == 'request' and 'id' in r['message']}
        details = []
        for row in wires:
            if row['direction'] != 'response' or row.get('method') != 'tools/call':
                continue
            msg = row['message']
            req = requests.get(msg.get('id'), {})
            params = req.get('message', {}).get('params', {})
            payload = msg.get('result', {})
            is_error = bool(msg.get('error') or payload.get('isError'))
            detail = {'tool': params.get('name'), 'success': not is_error,
                      'milliseconds': round(1000 * (row['seconds'] - req['seconds']), 3) if req else None,
                      'response_bytes': row['bytes']}
            content = payload.get('content', [])
            try:
                data = json.loads(content[0]['text'])
            except (ValueError, KeyError, IndexError, TypeError):
                data = {}
            if isinstance(data, dict):
                detail.update({k: data[k] for k in ('filesAnalyzed', 'coverageStatus', 'filesSelected') if k in data})
                if 'assessment' in data:
                    detail['assessment'] = data['assessment']['outcome']
                    detail['graph'] = data['assessment']['graph']
                if 'paths' in data:
                    detail['derived_resolutions'] = sorted({e['resolution'] for path in data['paths'] for e in path['edges'] if e.get('resolution')})
            details.append(detail)
        result['mcp_responses'] = details
        result['model_call_definition_available_by_invocation'] = bool(result['wire_tool_calls'])
        grade = grades.get(key)
        if grade is None or len(grade['facts']) != counts[job['case']]:
            raise ValueError('Missing or malformed manual grade: ' + key)
        grade['factual_correct'] = all(grade['facts'])
        grade['success_with_citations'] = bool(result['complete'] and grade['factual_correct'] and grade['citations_pass'])
        result['grade'] = grade
        results.append(result)
    aggregate = {}
    for arm in ('vanilla', 'mcp', 'skill'):
        rows = [r for r in results if r['arm'] == arm and 'grade' in r]
        usage = collections.Counter()
        for row in rows:
            usage.update(row.get('usage') or {})
        aggregate[arm] = {
            'planned': 12, 'recorded_attempts': len(rows), 'complete': sum(r['complete'] for r in rows),
            'success_with_citations': sum(r['grade']['success_with_citations'] for r in rows),
            'fact_units_satisfied': sum(sum(r['grade']['facts']) for r in rows),
            'fact_units_required': sum(len(r['grade']['facts']) for r in rows),
            'hard_success': sum(r['grade']['success_with_citations'] for r in rows if r['difficulty'] == 'hard'),
            'easy_success': sum(r['grade']['success_with_citations'] for r in rows if r['difficulty'] == 'easy'),
            'timeouts': sum(r['timeout'] for r in rows),
            'false_confidence_cases': sum(r['grade']['false_confidence'] for r in rows),
            'final_abstentions': sum(r['grade']['final_abstention'] for r in rows),
            'graph_answer_evidence_cases': sum(r['grade']['evidence_mode'] in ('graph_and_source', 'graph_with_source_fallback') for r in rows),
            'source_only_cases': sum(r['grade']['evidence_mode'] == 'source_only' for r in rows),
            'runs_with_mcp_calls': sum(r['wire_tool_calls'] > 0 for r in rows),
            'easy_runs_skipping_mcp_calls': sum(r['wire_tool_calls'] == 0 for r in rows if r['difficulty'] == 'easy'),
            'wire_tool_calls': sum(r['wire_tool_calls'] for r in rows),
            'wire_tool_successes': sum(r['wire_tool_successes'] for r in rows),
            'wire_tools_list': sum(r['wire_tools_list'] for r in rows),
            'visible_discovery_event_lower_bound': sum(r['discovery_events_observed'] for r in rows),
            'voluntary_discovery_calls': None,
            'initial_tool_schema_visibility': 'unobserved',
            'skill_reads_observed': sum(r.get('skill_read_observed', False) for r in rows),
            'files_read': None,
            'shell_commands_observed': sum(r['shell_commands_observed'] for r in rows),
            'shell_command_failures': sum(r['shell_command_failures'] for r in rows),
            'protocol_error_responses': dict(sum((collections.Counter(r['protocol_error_responses']) for r in rows), collections.Counter())),
            'usage_reported': dict(usage),
            'usage_missing_attempts': sum(r.get('usage') is None for r in rows),
            'median_seconds': round(statistics.median(r['seconds'] for r in rows), 3) if rows else None,
            'sum_seconds': round(sum(r['seconds'] for r in rows), 3),
            'cost_usd': None,
        }
    report = {'manifest_sha256': hashlib.sha256(a.manifest.read_bytes()).hexdigest(),
              'labels_sha256': hashlib.sha256((a.manifest.parent / 'labels.json').read_bytes()).hexdigest(),
              'aggregate': aggregate, 'results': results}
    text = json.dumps(report, indent=2) + '\n'
    if re.search(r'/Users/|/home/|/private/var/|account_id|access_token|refresh_token|sk-[A-Za-z0-9]{16}', text):
        raise ValueError('Potential private data in report; inspect before publication')
    a.output.write_text(text)
    print(json.dumps(aggregate, indent=2))

if __name__ == '__main__':
    main()
