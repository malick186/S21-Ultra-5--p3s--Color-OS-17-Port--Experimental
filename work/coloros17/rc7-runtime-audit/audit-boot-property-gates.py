#!/usr/bin/env python3
"""Check the SELinux permissions for the exact init readiness properties."""

import hashlib
import json
from pathlib import Path
import subprocess


PROJECT = Path(__file__).resolve().parent.parent
CONTEXTS = PROJECT / 'policy-integration/exact-contexts'
QUERY = PROJECT / 'policy-release/runtime-audit/query-policy'
POLICIES = {
    'V4': PROJECT / 'policy-release/compiler/strict-precise-v4/compiler-check-only.policy',
    'V5': PROJECT / 'rc6-policy/v5-final/policy',
}
EXACT_GATES = (
    ('hwservicemanager.ready', 'hwservicemanager', 'init'),
    ('vendor.tzdaemon', 'tzdaemon', 'init'),
    ('vendor.tzts_daemon', 'tztsd', 'init'),
    ('ro.casefolding.adjusted', 'casefolding_remover', 'init'),
    ('apexd.status', 'apexd', 'init'),
    ('apexd.status', 'apexd', 'keystore'),
    ('keystore.module_hash.sent', 'keystore', 'init'),
    ('odsign.key.done', 'odsign', 'init'),
    ('odsign.verification.done', 'odsign', 'init'),
    ('bpf.progs_loaded', 'bpfloader', 'init'),
    ('kcmdline.loaded', 'kcmdlinectrl', 'init'),
)


def load_contexts():
    exact, prefix = {}, {}
    for part, stem in (('system', 'plat'), ('system_ext', 'system_ext'),
                       ('product', 'product'), ('vendor', 'vendor')):
        path = CONTEXTS / part / f'{stem}_property_contexts'
        for line in path.read_text().splitlines():
            fields = line.split('#', 1)[0].split()
            if not fields:
                continue
            name, context, *options = fields
            table = exact if options[:1] == ['exact'] else prefix
            if name in table and context != table[name]:
                raise ValueError(f'Conflicting rules for {name}')
            table[name] = context
    return exact, prefix


def property_label(name, exact, prefix):
    if name in exact:
        return exact[name]
    literal = max((item for item in prefix if item != '*' and name.startswith(item)),
                  key=len, default='*')
    return prefix[literal]


def domain(name):
    return f'u:r:{name}:s0'


def enqueue(query, ident, source, target, family, permission):
    query[ident] = ['permit', ident, source, target, family, permission]


def check():
    exact, prefix = load_contexts()
    query, gates = {}, []
    for name, writer, reader in EXACT_GATES:
        label = property_label(name, exact, prefix)
        ident = f'{name}:{writer}:{reader}'
        enqueue(query, ident + ':set', domain(writer), label, 'property_service', 'set')
        enqueue(query, ident + ':socket-write', domain(writer),
                'u:object_r:property_socket:s0', 'sock_file', 'write')
        enqueue(query, ident + ':socket-connect', domain(writer),
                domain('init'), 'unix_stream_socket', 'connectto')
        for permission in ('getattr', 'open', 'read', 'map'):
            enqueue(query, f'{ident}:get-{permission}', domain(reader), label, 'file', permission)
        gates.append({'property': name, 'source': writer, 'observer': reader, 'label': label,
                      'checks': [key for key in query if key.startswith(ident + ':')]})

    payload = ''.join('\t'.join(line) + '\n' for line in query.values())
    details = {}
    for revision, policy in POLICIES.items():
        result = subprocess.run([QUERY, policy], input=payload, capture_output=True, text=True, check=True)
        replies = {line[0]: line[1] for line in (row.split('\t') for row in result.stdout.splitlines())}
        if replies.keys() != query.keys():
            raise ValueError(f'Policy {revision} produced incomplete replies')
        details[revision] = {'sha256': hashlib.sha256(policy.read_bytes()).hexdigest(), 'checks': replies}
    return {'scope': 'Offline access-vector audit using active RC6 property labels',
            'gates': gates, 'policy': details}


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
