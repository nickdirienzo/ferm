"""Pure transition and eligibility logic. Inputs to this module are data."""
import base64
from copy import deepcopy

from .store import Invalid, digest, fields, fingerprint, ident, require, safe_path, string


def validate_register(reg, ratified=True):
    fields(reg, 'version subject intents requirements origins ratifications lineage')
    require(type(reg['version']) is int and reg['version'] == 1, "unknown register version")
    string(reg['subject'])
    for name in ('intents', 'requirements', 'origins', 'lineage'):
        require(isinstance(reg[name], dict), 'invalid register')
        for key, value in reg[name].items():
            ident(key)
            string(value)
    reqs, intents = reg['requirements'], reg['intents']
    require(set(reqs).isdisjoint(intents) and set(reqs) == set(reg['origins']), "invalid intent links")
    require(set(reg['origins'].values()) <= set(intents), "unknown intent")
    claimed = []
    require(isinstance(reg['ratifications'], list), 'invalid ratification history')
    for batch in reg['ratifications']:
        fields(batch, 'ids reply source')
        string(batch['reply'])
        string(batch['source'])
        require(isinstance(batch['ids'], list), 'invalid ratification IDs')
        claimed.extend(batch['ids'])
    if ratified:
        require(sorted(claimed) == sorted([*reqs, *intents]), "incomplete or duplicate ratification provenance")


def validate_finding(f):
    fields(f, 'candidate requirement revision investigator model run initial assessment mechanism observations argument assumptions limitations challenge doubts controls parent')
    for key in ('investigator', 'model', 'run', 'requirement'):
        ident(f[key])
    require(f['model'].lower() not in ('unknown', 'unspecified'), 'distinct underlying model must be identified')
    fingerprint(f['revision'])
    fingerprint(f['candidate'])
    require(type(f['initial']) is bool, 'initial must be boolean')
    require(f['assessment'] in ('met', 'unmet', 'undetermined', 'inapplicable'), 'invalid assessment')
    for key in ('mechanism', 'observations', 'argument', 'assumptions', 'limitations', 'challenge', 'controls'):
        string(f[key])
    require(isinstance(f['doubts'], list), 'invalid doubts')
    for doubt in f['doubts']:
        fields(doubt, 'id target concern material')
        ident(doubt['id'])
        for key in ('target', 'concern'):
            string(doubt[key])
        require(type(doubt['material']) is bool, 'invalid materiality')
    require(len({d['id'] for d in f['doubts']}) == len(f['doubts']), 'duplicate doubt')
    if f['initial']:
        require(f['parent'] is None, 'initial finding cannot reference another submission')
    else:
        fingerprint(f['parent'])


class Casebook:
    def __init__(self, events=()):
        self.register = None
        self.fixture = False
        self.bindings = {}
        self.checks = {}
        self.reviews = {}
        self.approvals = {}
        self.candidates = {}
        self.findings = {}
        self.results = []
        self.decisions = []
        self.gaps = []
        self.proposals = {}
        self.used = set()
        self.protected = set()
        self.latest = {}
        self.violations = []
        for event in events:
            self.apply(event['kind'], event['data'])

    def policy(self):
        return digest(dict(bindings=self.bindings, checks=self.checks, reviews=self.reviews,
                           approvals=self.approvals, cache='disabled', minimum_models=2))

    def revision(self, req):
        intent = self.register['origins'][req]
        return digest([req, self.register['requirements'][req], intent, self.register['intents'][intent]])

    def record_revision(self, reg, req):
        intent = reg['origins'][req]
        return digest([req, reg['requirements'][req], intent, reg['intents'][intent]])

    def apply(self, kind, d):
        if kind == 'seed':
            fields(d, 'register fixture')
            require(self.register is None and type(d['fixture']) is bool, 'workspace already initialized')
            validate_register(d['register'])
            self.register = deepcopy(d['register'])
            self.fixture = d['fixture']
            self.used.update(self.register['requirements'])
            self.used.update(self.register['intents'])
            self.used.update(self.register['lineage'])
            return
        require(self.register is not None, 'missing register')
        if kind == 'proposal':
            fields(d, 'base register explanation')
            require(d['base'] == digest(self.register), 'stale proposal base')
            validate_register(d['register'], ratified=False)
            string(d['explanation'])
            new = d['register']
            for key in ('requirements', 'intents'):
                added = set(new[key]) - set(self.register[key])
                require(not added.intersection(self.used), 'retired identifier cannot be reused')
            self.proposals[digest(d)] = deepcopy(d)
        elif kind == 'ratify':
            fields(d, 'proposal human')
            string(d['human'])
            proposal = self.proposals[d['proposal']]
            require(proposal['base'] == digest(self.register), 'stale proposal base')
            new = proposal['register']
            require(new != self.register, 'unchanged proposal')
            for key in list(self.bindings):
                if key not in new['requirements'] or self.revision(key) != self.record_revision(new, key):
                    del self.bindings[key]
            new = deepcopy(new)
            retained = []
            changed = []
            for key in ('intents', 'requirements'):
                for name, text in new[key].items():
                    if self.register[key].get(name) == text and (key == 'intents' or
                            self.record_revision(new, name) == self.revision(name)):
                        retained.append(name)
                    else:
                        changed.append(name)
            new['ratifications'] = []
            for batch in self.register['ratifications']:
                ids = [name for name in batch['ids'] if name in retained]
                if ids:
                    new['ratifications'].append(dict(batch, ids=ids))
            if changed:
                new['ratifications'].append(dict(ids=changed, reply='Explicit local ratification',
                                                source=d['human'] + ' · proposal ' + d['proposal']))
            validate_register(new)
            self.register = new
            self.used.update(new['requirements'])
            self.used.update(new['intents'])
        elif kind == 'gap':
            fields(d, 'intent revision text')
            require(d['intent'] in self.register['intents'] and
                    d['revision'] == digest(self.register['intents'][d['intent']]), 'unknown intent revision')
            string(d['text'])
            self.gaps.append(d)
        elif kind == 'binding':
            fields(d, 'requirement first rationale checks human')
            require(d['requirement'] in self.register['requirements'], 'unknown obligation')
            require(d['first'] in ('merge', 'release', 'inapplicable', 'unknown'), 'invalid action')
            string(d['rationale'])
            string(d['human'])
            require(isinstance(d['checks'], list) and len(set(d['checks'])) == len(d['checks']), 'duplicate checks')
            require(all(k in self.checks for k in d['checks']), 'unknown check')
            self.bindings[d['requirement']] = deepcopy(d)
        elif kind == 'check':
            fields(d, 'name file expected method harness')
            require(d['method'] in ('digest', 'orderly', 'crash'), 'unknown check method')
            fingerprint(d['harness'])
            ident(d['name'])
            safe_path(d['file'])
            fingerprint(d['expected'])
            self.checks[d['name']] = deepcopy(d)
        elif kind in ('check-review', 'check-approval'):
            fields(d, 'name procedure actor rationale')
            require(d['procedure'] == digest(self.checks[d['name']]), 'procedure changed')
            string(d['actor'])
            string(d['rationale'])
            if kind == 'check-approval':
                require(d['procedure'] in self.reviews, 'independent review missing')
                self.approvals[d['procedure']] = d
            else:
                self.reviews[d['procedure']] = d
        elif kind == 'freeze':
            fields(d, 'branch register policy harness environment files' + (' freeze_id' if 'freeze_id' in d else ''))
            if 'freeze_id' in d:
                ident(d['freeze_id'])
            ident(d['branch'])
            require(d['register'] == digest(self.register) and d['policy'] == self.policy(), 'stale candidate inputs')
            fingerprint(d['harness'])
            fields(d['environment'], 'os machine python')
            for value in d['environment'].values():
                string(value)
            require(isinstance(d['files'], dict) and d['files'], 'missing artifact bytes')
            for name, data in d['files'].items():
                safe_path(name)
                require(isinstance(data, str), 'invalid artifact encoding')
                base64.b64decode(data, validate=True)
            cid = digest(d)
            self.candidates[cid] = deepcopy(d)
            self.latest[d['branch']] = cid
        elif kind == 'finding':
            validate_finding(d)
            self.current(d['candidate'], d['requirement'])
            require(d['revision'] == self.revision(d['requirement']), 'wrong requirement revision')
            related = self.submissions(d['candidate'], d['requirement'])
            require(all(f['run'] != d['run'] for f in related), 'duplicate investigation run')
            if d['initial']:
                require(all(f['investigator'] != d['investigator'] for f in related if f['initial']),
                        'duplicate initial investigator')
            else:
                require(d['parent'] in {digest(f) for f in related}, 'unknown follow-up target')
            self.findings[digest(d)] = deepcopy(d)
        elif kind == 'replay':
            fields(d, 'candidate requirement name procedure outcome observation')
            self.current(d['candidate'], d['requirement'])
            check = self.checks[d['name']]
            require(d['name'] in self.bindings[d['requirement']]['checks'], 'unbound check')
            require(d['procedure'] == digest(check) and d['procedure'] in self.approvals, 'unapproved procedure')
            require(d['outcome'] in ('pass', 'fail', 'timeout', 'error'), 'invalid outcome')
            string(d['observation'])
            self.results.append(d)
        elif kind == 'decision':
            fields(d, 'candidate requirement revision policy investigations evidence assessment human rationale answered')
            cid, req = d['candidate'], d['requirement']
            self.current(cid, req)
            require(d['revision'] == self.revision(req) and d['policy'] == self.policy(), 'stale review')
            require(d['investigations'] == self.investigation_set(cid, req) and
                    d['evidence'] == self.evidence_set(cid, req), 'evidence changed during review')
            require(d['assessment'] in ('met', 'unmet', 'more-evidence', 'declined', 'undetermined'), 'invalid decision')
            string(d['human'])
            string(d['rationale'])
            require(isinstance(d['answered'], dict), 'invalid doubt dispositions')
            doubts = self.doubts(cid, req)
            for key, rationale in d['answered'].items():
                require(key in doubts, 'unknown doubt')
                string(rationale)
            if d['assessment'] == 'met':
                require(self.bindings.get(req, {}).get('first') in ('merge', 'release'), 'unresolved applicability')
                require(not self.prerequisites(cid, req, d), 'blocking conditions prevent accepting met')
                self.protected.add((self.candidates[cid]['branch'], req))
            self.decisions.append(deepcopy(d))
        elif kind == 'violation':
            fields(d, 'candidate requirement human observation')
            self.current(d['candidate'], d['requirement'])
            string(d['human'])
            string(d['observation'])
            self.violations.append(d)
        else:
            raise Invalid(f'unknown record type {kind}')

    def current(self, cid, req):
        c = self.candidates[cid]
        require(c['register'] == digest(self.register) and c['policy'] == self.policy(), 'candidate is stale')
        require(req in self.register['requirements'], 'unknown obligation')
        require(self.latest[c['branch']] == cid, 'superseded branch candidate')

    def submissions(self, cid, req):
        return [f for f in self.findings.values() if (f['candidate'], f['requirement']) == (cid, req)]

    def observations(self, cid, req):
        return [r for r in self.results if (r['candidate'], r['requirement']) == (cid, req)]

    def investigation_set(self, cid, req):
        return digest(sorted(digest(f) for f in self.submissions(cid, req)))

    def evidence_set(self, cid, req):
        violations = [v for v in self.violations if (v['candidate'], v['requirement']) == (cid, req)]
        return digest([self.investigation_set(cid, req), self.observations(cid, req), violations])

    def doubts(self, cid, req):
        return {digest(f) + '/' + d['id']: d for f in self.submissions(cid, req) for d in f['doubts']}

    def decision(self, cid, req):
        return next((d for d in reversed(self.decisions) if (d['candidate'], d['requirement']) == (cid, req)), None)

    def prerequisites(self, cid, req, decision):
        reasons = []
        models = {f['model'] for f in self.submissions(cid, req) if f['initial']}
        if len(models) < 2:
            reasons.append('SDLC-011 · Missing independent initial findings from two distinct models')
        for key, doubt in self.doubts(cid, req).items():
            if doubt['material'] and key not in (decision or {}).get('answered', {}):
                reasons.append('Open material doubt · ' + doubt['concern'])
        for v in self.violations:
            if (v['candidate'], v['requirement']) == (cid, req):
                reasons.append('SDLC-009 · Confirmed violation · ' + v['observation'])
        for name in self.bindings.get(req, {}).get('checks', []):
            if digest(self.checks[name]) not in self.approvals:
                reasons.append('SDLC-039 · Check lacks review or human approval · ' + name)
            obs = [r for r in self.observations(cid, req) if r['name'] == name]
            outcome = obs[-1]['outcome'] if obs else 'missing'
            if outcome != 'pass':
                reasons.append(f'SDLC-041 · Required check {name} · {outcome}')
        return reasons

    def evaluate(self, cid, action, local_harness, local_environment):
        require(action in ('merge', 'release'), 'unknown action')
        c = self.candidates[cid]
        global_reasons = []
        if c['policy'] != self.policy() or c['register'] != digest(self.register):
            global_reasons.append('Frozen policy or register is stale')
        if c['harness'] != local_harness or c['environment'] != local_environment:
            global_reasons.append('Verification machinery or operating environment changed')
        if self.latest[c['branch']] != cid:
            global_reasons.append('Candidate superseded on this branch')
        if not self.register['requirements']:
            global_reasons.append('No ratified obligations in register')
        rows = {}
        for req in sorted(self.register['requirements']):
            binding = self.bindings.get(req, {})
            first = binding.get('first', 'unknown')
            protected = (c['branch'], req) in self.protected
            binding_now = protected or first == 'merge' or (action == 'release' and first == 'release')
            reasons = []
            if first == 'unknown':
                reasons.append('SDLC-042 · Applicability undetermined')
            if binding_now:
                d = self.decision(cid, req)
                reasons += self.prerequisites(cid, req, d)
                if not d:
                    reasons.append('SDLC-008 · No human decision for this candidate')
                elif d['investigations'] != self.investigation_set(cid, req):
                    reasons.append('SDLC-029 · Fresh investigation requires fresh human decision')
                elif d['assessment'] != 'met':
                    reasons.append('SDLC-015 · Human decision · ' + d['assessment'])
            rows[req] = dict(first=first, protected=protected, binding=binding_now, reasons=reasons)
        return global_reasons, rows
