#!/usr/bin/env python3
"""Transparent stdio recorder. Logs are PRIVATE; publish only sanitized summaries."""
import hashlib
import json
import subprocess
import sys
import threading
import time
from pathlib import Path


def main():
    launcher, trace = sys.argv[1:]
    pending = {}
    lock = threading.Lock()
    with Path(trace).open('a', buffering=1) as log, Path(trace + '.stderr').open('ab') as err:
        def record(direction, raw):
            obj = json.loads(raw)
            with lock:
                if direction == 'request' and 'method' in obj and 'id' in obj:
                    pending[obj['id']] = obj
                request = pending.get(obj.get('id'), {})
                row = {'direction': direction, 'seconds': time.monotonic(),
                       'method': obj.get('method', request.get('method')), 'bytes': len(raw),
                       'message': obj}
                if row['method'] == 'tools/list' and 'result' in obj:
                    row['catalog_sha256'] = hashlib.sha256(raw).hexdigest()
                log.write(json.dumps(row) + '\n')
        p = subprocess.Popen([launcher, '--stdio'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        def forward():
            try:
                for raw in sys.stdin.buffer:
                    record('request', raw)
                    p.stdin.write(raw)
                    p.stdin.flush()
            except (BrokenPipeError, OSError):
                pass
            finally:
                p.stdin.close()
        threading.Thread(target=forward, daemon=True).start()
        try:
            for raw in p.stdout:
                record('response', raw)
                sys.stdout.buffer.write(raw)
                sys.stdout.buffer.flush()
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()

if __name__ == '__main__':
    main()
