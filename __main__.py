"""Run with python3 -m ferm --state DIRECTORY COMMAND."""
import argparse
import base64
import difflib
import json
from pathlib import Path
import sys
import uuid

from . import checks
from .model import Casebook
from .report import render
from .store import Invalid, append, atomic, digest, environment, harness, journal, raw_digest, read, require, snapshot


def cli():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state', required=True)
    sub = p.add_subparsers(dest='cmd', required=True)

    def command(name, arguments):
        cmd = sub.add_parser(name)
        for arg in arguments.split():
            cmd.add_argument(arg)
        return cmd

    command('init', 'register').add_argument('--fixture', action='store_true')
    command('freeze', 'source branch')
    command('packet', 'candidate requirement output')
    command('submit', 'file')
    command('propose', 'file explanation')
    command('ratify', 'proposal human')
    command('gap', 'intent text')
    command('bind', 'requirement first human rationale').add_argument('--check', action='append', default=[])
    command('check', 'name method file expected')
    command('check-review', 'name actor rationale')
    command('check-approval', 'name actor rationale')
    command('replay', 'candidate requirement name')
    command('decide', 'candidate requirement evidence assessment human rationale').add_argument('--answers', type=read, default={})
    command('violation', 'candidate requirement human observation')
    command('inspect', 'candidate requirement')
    command('gate', 'candidate action')
    command('report', 'candidate action output')
    return p


def procedure_identity():
    return raw_digest(Path(checks.__file__).read_bytes())


def run(args, emit=print):
    with journal(args.state, create=args.cmd == 'init') as events:
        book = Casebook(events)

        def save(kind, data):
            book.apply(kind, data)
            append(events, kind, data)
            return digest(data)

        cmd = args.cmd
        if cmd == 'init':
            emit(save('seed', dict(register=read(args.register), fixture=args.fixture)))
        elif cmd == 'freeze':
            source = Path(args.source).resolve()
            state = Path(args.state).resolve()
            require(source != state and source not in state.parents and state not in source.parents,
                    'keep the journal and source tree separate')
            emit(save('freeze', dict(branch=args.branch, freeze_id=uuid.uuid4().hex, register=digest(book.register), policy=book.policy(),
                                     environment=environment(), harness=harness(), files=snapshot(source))))
        elif cmd == 'propose':
            new = read(args.file)
            data = dict(base=digest(book.register), register=new, explanation=args.explanation)
            pid = save('proposal', data)
            for line in difflib.unified_diff(json.dumps(book.register, ensure_ascii=False, indent=2).splitlines(),
                                             json.dumps(new, ensure_ascii=False, indent=2).splitlines(),
                                             fromfile='current', tofile='proposed', lineterm=''):
                emit(line)
            emit('Ratification makes all candidate acceptances stale while caching is off.')
            emit(pid)
        elif cmd == 'ratify':
            emit(save(cmd, dict(proposal=args.proposal, human=args.human)))
        elif cmd == 'gap':
            emit(save(cmd, dict(intent=args.intent, revision=digest(book.register['intents'][args.intent]), text=args.text)))
        elif cmd == 'bind':
            emit(save('binding', dict(requirement=args.requirement, first=args.first, human=args.human,
                                      rationale=args.rationale, checks=args.check)))
        elif cmd == 'check':
            emit(save(cmd, dict(name=args.name, method=args.method, file=args.file, expected=args.expected,
                                harness=procedure_identity())))
        elif cmd in ('check-review', 'check-approval'):
            procedure = digest(book.checks[args.name])
            emit(save(cmd, dict(name=args.name, procedure=procedure, actor=args.actor, rationale=args.rationale)))
        elif cmd == 'submit':
            emit(save('finding', read(args.file)))
        elif cmd == 'violation':
            emit(save(cmd, dict(candidate=args.candidate, requirement=args.requirement,
                                human=args.human, observation=args.observation)))
        else:
            cid = book.latest.get(args.candidate, args.candidate)
            candidate = book.candidates[cid]
            if cmd in ('gate', 'report'):
                if cmd == 'report':
                    atomic(args.output, render(book, cid, args.action))
                    emit(args.output)
                    return 0
                issues, rows = book.evaluate(cid, args.action, harness(), environment())
                reasons = issues + [req + ' · ' + reason for req, row in rows.items() for reason in row['reasons']]
                emit(json.dumps(dict(action=args.action, eligible=not reasons, fixture=book.fixture, blockers=reasons),
                                indent=2, ensure_ascii=False))
                return 1 if reasons else 0
            req = args.requirement
            book.current(cid, req)
            require(candidate['harness'] == harness() and candidate['environment'] == environment(),
                    'freeze a current candidate for this verifier environment')
            if cmd == 'replay':
                check = book.checks[args.name]
                require(digest(check) in book.approvals, 'missing independent review or explicit human check approval')
                require(args.name in book.bindings[req]['checks'], 'unbound check')
                require(check['harness'] == procedure_identity(), 'approved check implementation changed')
                try:
                    outcome, observation = checks.run(check, candidate['files'])
                except (OSError, ValueError) as exc:
                    outcome, observation = 'error', str(exc)
                save(cmd, dict(candidate=cid, requirement=req, name=args.name, procedure=digest(check),
                               outcome=outcome, observation=observation))
                emit(json.dumps(dict(outcome=outcome, observation=observation), ensure_ascii=False))
                return 0 if outcome == 'pass' else 1
            if cmd == 'packet':
                out = Path(args.output)
                require(not out.exists(), 'investigation packet path already exists')
                out.mkdir(parents=True)
                packet = dict(version=1, candidate=cid, requirement=req, revision=book.revision(req),
                              statement=book.register['requirements'][req], intent=book.register['intents'][book.register['origins'][req]],
                              scope=book.bindings.get(req), ratification=book.register['ratifications'],
                              threat_model='Local operator supplies the frozen inputs. Independently examine the exact supplied bytes in the authorized test environment and withhold other findings until initial submission.',
                              manifest=candidate)
                atomic(out / 'packet.json', json.dumps(packet, ensure_ascii=False, indent=2))
                for name, encoded in candidate['files'].items():
                    file = out / 'source' / name
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_bytes(base64.b64decode(encoded))
                emit(str(out))
            elif cmd == 'inspect':
                emit(json.dumps(dict(candidate=cid, requirement=req, revision=book.revision(req),
                                     evidence=book.evidence_set(cid, req), findings=book.submissions(cid, req),
                                     observations=book.observations(cid, req), doubts=book.doubts(cid,req)), indent=2))
            elif cmd == 'decide':
                emit(save('decision', dict(candidate=cid, requirement=req, revision=book.revision(req),
                                           policy=book.policy(), investigations=book.investigation_set(cid,req),
                                           evidence=args.evidence, assessment=args.assessment, human=args.human,
                                           rationale=args.rationale, answered=args.answers)))
        return 0


if __name__ == '__main__':
    try:
        sys.exit(run(cli().parse_args()))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print('Blocked:', exc, file=sys.stderr)
        sys.exit(2)
