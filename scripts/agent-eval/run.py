#!/usr/bin/env python3
"""Fresh, bounded Codex CLI evaluations; never reads any Codex session directory.

Inputs and labels stay outside agent working roots. Raw events/wire logs stay private.
The caller must review summaries before publishing. Requires codex exec 0.180+.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import threading

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SKILL = ROOT / '.agents/skills/code-reason-source-navigation'
STOP = threading.Event()
STOP_REASON = []

TOOLS = ['reason_analyze_project', 'reason_find_callers', 'reason_find_callees',
         'reason_slice_call_graph', 'reason_find_call_paths', 'reason_query_dataflow',
         'reason_resolve_location']


def rows(path):
    if not path.exists():
        return []
    output = []
    for line in path.read_text().splitlines():
        try:
            output.append(json.loads(line))
        except ValueError:
            pass
    return output


def configuration(work, out, arm, launcher):
    # Disable only local skills discovered in standard skill directories, not by reading
    # unrelated config, conversations or research. The repo skill is copied explicitly.
    disabled = []
    for base in (Path.home() / '.agents/skills', Path.home() / '.codex/skills', Path('/etc/codex/skills')):
        if base.is_dir():
            disabled += [str(p.resolve()) for p in base.glob('*/SKILL.md')]
    settings = ['skills.bundled.enabled=false', 'features.plugins=false', 'features.apps=false',
                'features.memories=false', 'features.multi_agent=false', 'features.multi_agent_v2=false',
                'features.shell_snapshot=false', 'features.omit_skill_descriptions=true',
                'memories.generate_memories=false', 'memories.use_memories=false',
                'tool_output_token_limit=4000',
                'sqlite_home=' + json.dumps(str(out / 'state')),
                'skills.config=[' + ','.join('{path=' + json.dumps(p) + ',enabled=false}' for p in sorted(disabled)) + ']']
    if arm != 'vanilla':
        settings += ['mcp_servers.code_reason.command=' + json.dumps(sys.executable),
                     'mcp_servers.code_reason.args=' + json.dumps([str(HERE / 'wire_proxy.py'), str(launcher), str(out / 'wire.jsonl')]),
                     'mcp_servers.code_reason.enabled_tools=' + json.dumps(TOOLS),
                     'mcp_servers.code_reason.required=true',
                     'mcp_servers.code_reason.startup_timeout_sec=60',
                     'mcp_servers.code_reason.tool_timeout_sec=120']
        for key in ('JAVA_HOME', 'PYTHONPATH', 'JEP_LIBRARY_PATH', 'JAVA_OPTS'):
            if key in os.environ:
                settings.append('mcp_servers.code_reason.env.' + key + '=' + json.dumps(os.environ[key]))
    return settings


def run_one(job, manifest, args):
    case = next(c for c in manifest['cases'] if c['id'] == job['case'])
    arm = job['arm']
    if shutil.disk_usage(args.output).free < 25 * 1024**3:
        STOP_REASON.append('Free disk below 25 GiB')
        STOP.set()
    if STOP.is_set():
        return {'case': case['id'], 'arm': arm, 'not_run': True, 'blocker': STOP_REASON[0]}
    out = args.output / (case['id'] + '-' + arm)
    out.mkdir(parents=True, exist_ok=True)
    result_file = out / 'result.json'
    if result_file.exists():
        return json.loads(result_file.read_text())
    # Refuse to overwrite an interrupted attempt: the attempt remains reportable.
    if (out / 'started.json').exists():
        raise RuntimeError('Interrupted attempt needs explicit adjudication: ' + str(out))
    work = out / 'work'
    shutil.copytree(args.sources / case['repo'], work, ignore=shutil.ignore_patterns('.git', '.agents', '.codex', '__pycache__'))
    if arm == 'skill':
        shutil.copytree(SKILL, work / '.agents/skills' / SKILL.name)
    settings = configuration(work, out, arm, args.launcher)
    prompt = manifest['prompt_prefix'] + '\n\n' + case['prompt']
    if job.get('cue'):
        prompt += '\n\n' + job['cue']
    (out / 'prompt.txt').write_text(prompt)
    (out / 'settings.json').write_text(json.dumps(settings, indent=2))
    cmd = [args.codex, 'exec', '--ignore-user-config', '--ignore-rules', '--ephemeral',
           '--no-read-memories', '--no-subagents', '--web-search', 'disabled',
           '--reasoning-summary', 'none', '-m', manifest['model'], '--effort', manifest['effort'],
           '-s', 'read-only', '--approvals-reviewer', 'auto-review', '--skip-git-repo-check',
           '--json', '-C', str(work), '-o', str(out / 'answer.txt')]
    for setting in settings:
        cmd += ['-c', setting]
    cmd += [prompt]
    (out / 'started.json').write_text(json.dumps({'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'job': job}))
    started = time.monotonic()
    timeout = False
    with (out / 'events.jsonl').open('w') as events, (out / 'stderr.log').open('w') as stderr:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=events, stderr=stderr, start_new_session=True)
        try:
            proc.wait(timeout=manifest['timeout_seconds'])
        except subprocess.TimeoutExpired:
            timeout = True
        finally:
            # Kill only this invocation's process group, including MCP descendants.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
    elapsed = round(time.monotonic() - started, 3)
    ev = rows(out / 'events.jsonl')
    wire = rows(out / 'wire.jsonl')
    requests = [r for r in wire if r['direction'] == 'request']
    responses = [r for r in wire if r['direction'] == 'response']
    calls = [r for r in requests if r['method'] == 'tools/call']
    successful = [r for r in responses if r['method'] == 'tools/call' and 'result' in r['message'] and not r['message']['result'].get('isError')]
    answer = (out / 'answer.txt').read_text() if (out / 'answer.txt').exists() else None
    usage = next((r.get('usage') for r in reversed(ev) if r.get('type') == 'turn.completed'), None)
    completed_items = [r.get('item', {}) for r in ev if r.get('type') == 'item.completed']
    discovery = [i for i in completed_items if 'search' in i.get('type', '').lower() or 'search' in i.get('tool', '').lower()]
    commands = [i for i in completed_items if i.get('type') == 'command_execution']
    # File reads and schema exposure cannot be inferred reliably from shell command counts.
    result = {'case': case['id'], 'arm': arm, 'seconds': elapsed, 'exit_code': proc.returncode,
              'timeout': timeout, 'complete': answer is not None, 'usage': usage, 'answer': answer,
              'wire_tools_list': sum(r['method'] == 'tools/list' for r in requests),
              'wire_tool_calls': len(calls), 'wire_tool_successes': len(successful),
              'wire_call_names': [r['message']['params']['name'] for r in calls],
              'wire_request_bytes': sum(r['bytes'] for r in requests),
              'wire_response_bytes': sum(r['bytes'] for r in responses),
              'discovery_events_observed': len(discovery), 'discovery_event_types': [i.get('type') for i in discovery],
              'shell_commands_observed': len(commands), 'files_read': None,
              'skill_read_observed': any('cat .agents/skills/code-reason-source-navigation/SKILL.md' in i.get('command', '') for i in commands),
              'initial_tool_schema_visibility': 'unobserved', 'voluntary_discovery_calls': None, 'cost_usd': None,
              'prompt_sha256': hashlib.sha256(prompt.encode()).hexdigest()}
    # Only stop the remaining queue on explicit account exhaustion/authentication errors.
    error_events = [r for r in ev if r.get('type') in ('error', 'turn.failed')]
    errors = json.dumps(error_events).lower()
    if any(term in errors for term in ('usage limit', 'quota exceeded', 'insufficient_quota', 'authentication', 'unauthorized')):
        STOP_REASON.append('Account/resource error in a recorded attempt; inspect its private stderr/events')
        STOP.set()
    result_file.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ('case', 'arm', 'complete', 'seconds', 'wire_tool_calls', 'timeout')}), flush=True)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--sources', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--launcher', type=Path, required=True)
    p.add_argument('--codex', default='codex')
    p.add_argument('--jobs', type=int, default=1, choices=(1, 2))
    p.add_argument('--only', help='case-arm, for a frozen individual attempt')
    args = p.parse_args()
    for name in ('sources', 'output', 'launcher'):
        setattr(args, name, getattr(args, name).resolve())
    manifest = json.loads(args.manifest.read_text())
    freeze_path = args.manifest.parent / 'freeze.json'
    if freeze_path.exists():
        freeze = json.loads(freeze_path.read_text())
        for relative, expected in freeze['files_sha256'].items():
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            if actual != expected:
                raise RuntimeError('Frozen input changed: ' + relative)
        for repo in manifest.get('repositories', []):
            digest = hashlib.sha256()
            for relative, expected in repo['source_files_sha256'].items():
                file = args.sources / repo['name'] / relative
                if hashlib.sha256(file.read_bytes()).hexdigest() != expected:
                    raise RuntimeError('Pinned source changed: ' + str(file))
    if len(manifest['order']) > 36:
        raise RuntimeError('Primary run limit exceeded')
    jobs = manifest['order']
    if args.only:
        jobs = [j for j in jobs if j['case'] + '-' + j['arm'] == args.only]
        if not jobs:
            p.error('--only does not match a frozen job')
    args.output.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda job: run_one(job, manifest, args), jobs))
    (args.output / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
    if STOP.is_set():
        print('BLOCKED: ' + STOP_REASON[0], flush=True)

if __name__ == '__main__':
    main()
