"""Two fixed subprocess probes for the allowlisted, trusted settings demonstration."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import selectors
import subprocess
import sys
import tempfile

from .store import require


def exchange(process, request):
    process.stdin.write(json.dumps(request).encode() + b'\n')
    process.stdin.flush()
    line = b''
    # No buffered readline after a partial line. The outer runner bounds total time.
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while b'\n' not in line:
            if not selector.select(3):
                raise TimeoutError('protocol reply timed out')
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk or len(line) > 8192:
                raise ValueError('invalid or incomplete protocol reply')
            line += chunk
    return json.loads(line)


def settings_probe(program, mode):
    require(mode in ('orderly', 'crash'), 'unknown settings probe')
    log = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        script = root / 'settings.py'
        script.write_bytes(program)
        storage = root / 'store'
        storage.mkdir()
        children = []

        def launch():
            process = subprocess.Popen([sys.executable, '-I', '-B', str(script), str(storage)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, cwd=root, env={})
            children.append(process)
            return process

        try:
            value = secrets.token_hex(12)
            writer = launch()
            for setting in ('initial-' + value, value):
                saved = exchange(writer, {'op': 'save', 'value': setting})
                log.append({'acknowledgement': saved, 'expected': setting})
                if saved != {'saved': setting}:
                    return 'error', log + ['save precondition unmet']
            if mode == 'crash':
                writer.kill()
            else:
                writer.stdin.write(b'{"op":"exit"}\n')
                writer.stdin.flush()
            rc = writer.wait(timeout=3)
            log.append({'termination': mode, 'returncode': rc})
            if rc != (-9 if mode == 'crash' else 0):
                return 'error', log + ['termination precondition unmet']
            reader = launch()
            got = exchange(reader, {'op': 'get'})
            log.append({'relaunched_read': got})
            if not isinstance(got, dict) or set(got) != {'value'}:
                return 'error', log + ['response format mismatch']
            return ('pass' if got == {'value': value} else 'fail'), log
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            return 'timeout', log + [str(exc)]
        except (OSError, ValueError) as exc:
            return 'error', log + [str(exc)]
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait()
                child.stdin.close()
                child.stdout.close()


def run(check, files):
    import base64
    encoded = files.get(check['file'])
    if encoded is None:
        return 'error', 'Required artifact is absent'
    data = base64.b64decode(encoded, validate=True)
    actual = hashlib.sha512(data).hexdigest()
    if check['method'] == 'digest':
        return ('pass' if actual == check['expected'] else 'fail'), 'Observed file SHA-512 ' + actual
    # An approved executable probe is limited to individually pinned trusted demo bytes.
    require(actual == check['expected'], 'executable is outside trusted synthetic allowlist')
    outcome, log = settings_probe(data, check['method'])
    return outcome, json.dumps(log, ensure_ascii=False)
