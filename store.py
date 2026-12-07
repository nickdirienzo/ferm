"""Validated JSON and a local, append-only-by-interface event journal."""
import base64
import fcntl
import hashlib
import json
import os
import re
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, f"duplicate JSON field {key}")
        result[key] = value
    return result


def read(path):
    return json.loads(Path(path).read_text(), object_pairs_hook=pairs,
                      parse_constant=lambda value: require(False, "invalid number"))


def fields(obj, names):
    require(isinstance(obj, dict) and set(obj) == set(names.split()), f"expected fields: {names}")


def string(value):
    require(isinstance(value, str) and value.strip(), "expected nonempty text")


def ident(value):
    string(value)
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', value), "invalid identifier")


def raw_digest(data):
    return hashlib.sha512(data).hexdigest()


def digest(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return raw_digest(data.encode())


def fingerprint(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{128}', value), "invalid SHA-512")


def safe_path(name):
    string(name)
    require(all(re.fullmatch(r'[\w.-]+', part) and part not in ('.', '..')
                for part in name.split('/')), f"invalid relative file name {name!r}")


def atomic(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.writing-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


@contextmanager
def journal(directory, create=False):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = directory / 'journal.json'
        require(create or path.is_file(), "uninitialized workspace")
        events = read(path) if path.exists() else []
        require(isinstance(events, list), "invalid journal")
        previous = None
        for event in events:
            fields(event, 'version time kind data previous id')
            unsigned = {k: v for k, v in event.items() if k != 'id'}
            require(event['version'] == 1 and event['previous'] == previous and
                    digest(unsigned) == event['id'], "invalid journal chain")
            previous = event['id']
        size = len(events)
        yield events
        if len(events) != size:
            atomic(path, json.dumps(events, ensure_ascii=False, indent=2) + '\n')


def append(events, kind, data):
    previous = events[-1]['id'] if events else None
    event = dict(version=1, time=datetime.now(timezone.utc).isoformat(), kind=kind,
                 data=data, previous=previous)
    event['id'] = digest(event)
    events.append(event)
    return event['id']


def snapshot(directory):
    root = Path(directory)
    require(root.is_dir() and not root.is_symlink(), "expected a local source directory")
    files = {}
    for path in sorted(root.rglob('*')):
        name = path.relative_to(root).as_posix()
        if any(part in ('.git', '__pycache__') for part in path.relative_to(root).parts):
            continue
        safe_path(name)
        require(not path.is_symlink(), f"symlink outside snapshot contract: {name}")
        if path.is_dir():
            continue
        require(path.is_file(), f"unsupported file: {name}")
        files[name] = base64.b64encode(path.read_bytes()).decode('ascii')
    require(files, "empty snapshot")
    return files


def environment():
    import platform
    return dict(os=platform.platform(), machine=platform.machine(), python=sys.version)


def harness():
    root = Path(__file__).parent
    return digest({p.name: raw_digest(p.read_bytes()) for p in sorted(root.glob('*.py'))})
