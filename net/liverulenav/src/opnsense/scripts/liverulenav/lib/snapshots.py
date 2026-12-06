"""
    Copyright (c) 2026 Stephan Brauny
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    --------------------------------------------------------------------------------------
    Ruleset snapshots: "translation rule number -> configuration rule" per loaded ruleset.

    A snapshot is taken each time a ruleset becomes active (see plugins.inc.d/liverulenav.inc),
    so a log entry is resolved against the ruleset that was active when it was written.

    Storage (content addressed, identical rulesets share one file):
        <dir>/index.json        [{loaded_at, digest, consistent, trigger}, ...] sorted by loaded_at
        <dir>/map_<digest>.json mapping produced by build_mapping()
        <dir>/loads             one loaded_at per line, written synchronously on every load by the
                                plugin hook; a load without snapshot becomes an "unknown" period
"""
import hashlib
import json
import os
import time

from . import pfnat

KEEP_SECONDS = 14 * 86400
KEEP_MAX = 200
# a log entry this close to a ruleset change cannot be attributed to either ruleset safely
GRACE_SECONDS = 5
# attributes of a configuration item kept per rule
ITEM_KEYS = ('uuid', 'source', 'descr', 'derived', 'line', 'ref')


def build_mapping(entries, macros, pf_rules, nat_map):
    """ resolve every active translation rule of the main ruleset
        :return: dict {consistent, kinds: {kind: {consistent, rules: {nr: {...}}}}}
    """
    result = {'consistent': True, 'kinds': {}}
    for kind in ('nat', 'rdr', 'binat'):
        alignment = pfnat.align(entries, macros, kind, pf_rules[kind])
        broken = pfnat.verify_alignment(entries, macros, alignment, pf_rules[kind])
        consistent = alignment['consistent'] and not broken
        rules = {}
        for nr, (idx, _offset) in alignment['map'].items():
            if nr not in pf_rules[kind]:
                continue
            match = pfnat.match_config(entries, idx, nat_map)
            item = match['item']
            rules[str(nr)] = {
                'pf': pf_rules[kind][nr],
                'status': match['status'],
                'line': entries[idx]['line'],
                'descr': entries[idx]['descr'],
                'lineno': entries[idx]['lineno'],
                'item': {k: item.get(k) for k in ITEM_KEYS} if item else None,
                'pair_check': broken.get(nr, []),
            }
        result['kinds'][kind] = {'consistent': consistent, 'rules': rules}
        result['consistent'] = result['consistent'] and consistent
    return result


def digest(mapping):
    return hashlib.sha256(json.dumps(mapping, sort_keys=True).encode()).hexdigest()[:32]


def select_period(index, log_ts, grace=GRACE_SECONDS):
    """ snapshot active at log_ts
        :param index: list of {loaded_at, ...} sorted ascending
        :return: (entry or None, ambiguous)
    """
    selected = None
    following = None
    for entry in index:
        if entry['loaded_at'] <= log_ts:
            selected = entry
        elif following is None:
            following = entry
    if selected is None:
        return None, False
    ambiguous = (log_ts - selected['loaded_at'] < grace
                 or (following is not None and following['loaded_at'] - log_ts < grace))
    return selected, ambiguous


def timeline(index, loads):
    """ merge snapshots and load markers; loads without snapshot become periods without digest """
    known = {e['loaded_at'] for e in index}
    merged = list(index)
    for loaded_at in set(loads) - known:
        merged.append({'loaded_at': loaded_at, 'digest': None, 'consistent': False, 'trigger': 'missed'})
    return sorted(merged, key=lambda e: e['loaded_at'])


def prune(index, now, keep_seconds=KEEP_SECONDS, keep_max=KEEP_MAX):
    """ drop old periods, the most recent period is always kept """
    if not index:
        return index
    kept = [e for e in index[:-1] if now - e['loaded_at'] <= keep_seconds] + [index[-1]]
    return kept[-keep_max:]


class Store:
    def __init__(self, directory):
        self.directory = directory

    def _path(self, name):
        return os.path.join(self.directory, name)

    def _lock(self):
        import fcntl  # POSIX only, imported here so the pure functions stay testable anywhere
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        handle = open(self._path('.lock'), 'a+')
        fcntl.flock(handle, fcntl.LOCK_EX)
        return handle

    def index(self):
        try:
            with open(self._path('index.json'), 'r') as fh:
                data = json.load(fh)
            return sorted(data, key=lambda e: e['loaded_at']) if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def loads(self):
        try:
            with open(self._path('loads'), 'r') as fh:
                return [int(line) for line in fh.read().split() if line.isdigit()]
        except OSError:
            return []

    def timeline(self):
        return timeline(self.index(), self.loads())

    def mapping(self, mapping_digest):
        try:
            with open(self._path('map_%s.json' % mapping_digest), 'r') as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def _write_json(self, name, data):
        tmp = self._path(name + '.tmp')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as fh:
            json.dump(data, fh)
        os.replace(tmp, self._path(name))

    def record(self, loaded_at, mapping, trigger):
        """ store mapping for the ruleset loaded at loaded_at (idempotent per loaded_at) """
        lock = self._lock()
        try:
            mapping_digest = digest(mapping)
            if not os.path.exists(self._path('map_%s.json' % mapping_digest)):
                self._write_json('map_%s.json' % mapping_digest, mapping)
            index = [e for e in self.index() if e['loaded_at'] != loaded_at]
            index.append({'loaded_at': loaded_at, 'digest': mapping_digest,
                          'consistent': mapping['consistent'], 'trigger': trigger})
            index = prune(sorted(index, key=lambda e: e['loaded_at']), time.time())
            self._write_json('index.json', index)
            oldest = index[0]['loaded_at']
            loads = sorted(set(t for t in self.loads() if t >= oldest))
            with open(self._path('loads.tmp'), 'w') as fh:
                fh.write(''.join('%d\n' % t for t in loads))
            os.replace(self._path('loads.tmp'), self._path('loads'))
            # remove mappings no longer referenced
            referenced = {'map_%s.json' % e['digest'] for e in index}
            for name in os.listdir(self.directory):
                if name.startswith('map_') and name.endswith('.json') and name not in referenced:
                    os.remove(self._path(name))
            return mapping_digest
        finally:
            lock.close()
