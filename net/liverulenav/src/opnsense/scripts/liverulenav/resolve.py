#!/usr/local/bin/python3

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
    Resolve a translation (nat / rdr / binat) log entry to its pf rule and configuration item.

    Read-only: this script never changes configuration or the active ruleset.
    Output is a single JSON document on stdout.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import pfnat, snapshots  # noqa: E402

RULES_DEBUG = '/tmp/rules.debug'
RULES_ERROR = '/tmp/rules.debug.error'
CONFIG_XML = '/conf/config.xml'
NAT_MAP_SCRIPT = '/usr/local/opnsense/scripts/liverulenav/nat_rule_map.php'
NAT_MAP_CACHE = '/tmp/liverulenav_natmap.json'
PFCTL = '/sbin/pfctl'
PHP = '/usr/local/bin/php'
SNAPSHOT_DIR = '/var/db/liverulenav/snapshots'
UPNP_LEASES = '/var/run/miniupnpd.leases'
PATCH_SCRIPT = '/usr/local/opnsense/scripts/liverulenav/patch_fwlog.sh'
PLUGIN_INC = '/usr/local/etc/inc/plugins.inc.d/liverulenav.inc'
PKG_TRIGGER = '/usr/local/share/pkg/triggers/liverulenav.ucl'
FW_LOG_VOLT = '/usr/local/opnsense/mvc/app/views/OPNsense/Diagnostics/fw_log.volt'
EXTENSION_JS = '/usr/local/opnsense/www/js/diagnostics/fw_log/liverulenav.js'
# event of the live log details dialog (core extension point)
NATIVE_MARKER = 'firewall_log_details'

# tolerance between writing rules.debug and pf actually loading it
RELOAD_GRACE_SECONDS = 5


def run(cmd, timeout=20):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return -1, ''


def mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def table_tester(table, address, anchor=''):
    """ pfctl -t <table> -T test <address>
        exit code 0: all addresses match, 2: not all match, anything else: error (e.g. no such table)
    """
    if not re.match(r'^[A-Za-z0-9_.\-]{1,64}$', table):
        return None
    cmd = [PFCTL]
    if anchor:
        cmd += ['-a', anchor]
    cmd += ['-t', table, '-T', 'test', address]
    code, _ = run(cmd, timeout=5)
    if code == 0:
        return True
    if code == 2:
        return False
    return None


def parse_log_timestamp(value):
    """ filterlog timestamps are local time, either rfc5424 or rfc3164 """
    if not value:
        return None
    value = value.strip()
    for fmt in ('%Y-%m-%dT%H:%M:%S.%f', '%Y-%m-%dT%H:%M:%S'):
        try:
            return time.mktime(datetime.strptime(value, fmt).timetuple())
        except ValueError:
            pass
    try:
        now = datetime.now()
        parsed = datetime.strptime('%d %s' % (now.year, ' '.join(value.split())), '%Y %b %d %H:%M:%S')
        if parsed > now:
            parsed = parsed.replace(year=now.year - 1)
        return time.mktime(parsed.timetuple())
    except ValueError:
        return None


def load_nat_map():
    """ configuration -> generated lines, cached until config or ruleset changes """
    key = [mtime(CONFIG_XML), mtime(RULES_DEBUG)]
    try:
        with open(NAT_MAP_CACHE, 'r') as fh:
            cached = json.load(fh)
        if cached.get('key') == key:
            return cached.get('lines', []), True
    except (OSError, ValueError):
        pass
    code, output = run([PHP, NAT_MAP_SCRIPT], timeout=60)
    try:
        lines = json.loads(output) if code == 0 else None
    except ValueError:
        lines = None
    if lines is None:
        return None, False
    try:
        fd = os.open(NAT_MAP_CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as fh:
            json.dump({'key': key, 'lines': lines}, fh)
    except OSError:
        pass
    return lines, False


def read_state():
    """ active translation rules (main ruleset) and the generated ruleset, None on failure """
    code, output = run([PFCTL, '-vv', '-s', 'nat'])
    if code != 0:
        return None
    try:
        with open(RULES_DEBUG, 'r', encoding='utf-8', errors='replace') as fh:
            macros, entries = pfnat.parse_rules_debug(fh.read())
    except OSError:
        return None
    return pfnat.parse_pfctl_rules(output), macros, entries


def take_snapshot(trigger):
    """ record the mapping of the currently active ruleset.

        trigger "reload": queued by the plugin hook right after a successful load, always recorded
                          (an inconsistent mapping is stored as such, so its period is never
                          attributed to another ruleset).
        trigger "lookup": lazy fallback, recorded only when provably consistent with pf.
    """
    rules_mtime = mtime(RULES_DEBUG)
    state = read_state()
    nat_map, _cached = load_nat_map()
    if rules_mtime is None or state is None or nat_map is None:
        return {'status': 'error', 'message': 'unable to read ruleset state'}
    pf_rules, macros, entries = state
    mapping = snapshots.build_mapping(entries, macros, pf_rules, nat_map)
    if mtime(RULES_DEBUG) != rules_mtime:
        return {'status': 'skipped', 'message': 'ruleset changed during snapshot'}
    load_failed = os.path.isfile(RULES_ERROR) and os.path.getsize(RULES_ERROR) > 0
    if trigger == 'lookup' and (load_failed or not mapping['consistent']):
        return {'status': 'skipped', 'message': 'active ruleset not provably the generated one'}
    mapping_digest = snapshots.Store(SNAPSHOT_DIR).record(int(rules_mtime), mapping, trigger)
    return {'status': 'ok', 'loaded_at': int(rules_mtime), 'digest': mapping_digest,
            'consistent': mapping['consistent']}


def apply_item_flags(result, item, descr):
    if item is not None and item.get('derived'):
        result['flags'].append('auto_generated')
    if item is not None and item.get('source') in ('auto_snat', 'auto_dnat', 'plugin'):
        result['flags'].append('auto_generated')
    if result['status'] == 'not_found' and descr:
        # generated by the system without configuration counterpart
        result['flags'].append('auto_generated')


def resolve_historical(result, period, kind, nr, packet):
    """ resolve against the snapshot of the ruleset active when the log entry was written
        :return: result or None when no usable snapshot exists for that period
    """
    if not period.get('digest'):
        return None
    mapping = snapshots.Store(SNAPSHOT_DIR).mapping(period['digest'])
    if mapping is None or kind not in mapping.get('kinds', {}):
        return None
    kinfo = mapping['kinds'][kind]
    result['flags'].append('historical')
    result['snapshot'] = {'loaded_at': period['loaded_at'], 'consistent': kinfo['consistent']}
    if not kinfo['consistent']:
        result['flags'].append('alignment_inconsistent')
    rule = kinfo['rules'].get(str(nr))
    if rule is None:
        result.update(status='not_found', message='no %s rule @%d in ruleset of that time' % (kind, nr))
        result['flags'].append('rule_not_loaded')
        return result
    result['pf'] = {'nr': nr, 'anchor': '', 'text': rule['pf']}
    # table contents may have changed since, so table based address checks stay "unknown"
    result['checks'] = pfnat.validate_packet(rule['pf'], packet, None)
    if any(c['result'] == 'fail' for c in result['checks']):
        result['flags'].append('packet_mismatch')
    if rule.get('pair_check'):
        result['flags'].append('pair_mismatch')
        result['pair_check'] = rule['pair_check']
    result['generated'] = {'lineno': rule['lineno'], 'line': rule['line'], 'descr': rule['descr']}
    result['status'] = rule['status']
    result['item'] = rule['item']
    apply_item_flags(result, rule['item'], rule['descr'])
    return result


def resolve_anchor(result, anchor, kind, nr, packet):
    """ rules inside an anchor are created at runtime (e.g. by miniupnpd), not from config.xml """
    listing = 'rules' if kind == 'filter' else 'nat'
    code, output = run([PFCTL, '-P', '-a', anchor, '-vv', '-s', listing])
    if code != 0:
        result.update(status='error', message='unable to read rules of anchor %s' % anchor)
        return result
    rules = pfnat.parse_pfctl_numbered(output) if kind == 'filter' else pfnat.parse_pfctl_rules(output)[kind]
    pf_text = rules.get(nr)
    result['pf'] = {'nr': nr, 'anchor': anchor, 'text': pf_text}
    result['origin'] = 'upnp' if anchor.split('/')[0] == 'miniupnpd' else 'anchor'
    result['flags'].append('dynamic')
    if pf_text is None:
        # dynamic rules come and go without ruleset reload (e.g. expired port mapping)
        result.update(status='not_found', message='no rule @%d in anchor %s (anymore)' % (nr, anchor))
        result['flags'].append('rule_not_loaded')
        return result
    result['checks'] = pfnat.validate_packet(pf_text, packet, lambda t, a: table_tester(t, a, anchor))
    if any(c['result'] == 'fail' for c in result['checks']):
        # the number now belongs to another mapping
        result['flags'].append('packet_mismatch')
    if result['origin'] == 'upnp':
        upnp = pfnat.parse_upnp_rule(pf_text)
        try:
            with open(UPNP_LEASES, 'r', encoding='utf-8', errors='replace') as fh:
                lease = pfnat.find_lease(pfnat.parse_upnp_leases(fh.read()), upnp)
        except OSError:
            lease = None
        upnp['expires'] = lease['expires'] if lease else None
        upnp['lease_found'] = lease is not None
        upnp['anchor'] = anchor
        result['upnp'] = upnp
    result['status'] = 'dynamic'
    return result


def verify_all():
    """ diagnostics: align and pair check all translation rules of the main ruleset """
    code, output = run([PFCTL, '-vv', '-s', 'nat'])
    if code != 0:
        return {'status': 'error', 'message': 'unable to read active translation rules'}
    pf_rules = pfnat.parse_pfctl_rules(output)
    with open(RULES_DEBUG, 'r', encoding='utf-8', errors='replace') as fh:
        macros, entries = pfnat.parse_rules_debug(fh.read())
    result = {'status': 'ok', 'kinds': {}}
    for kind in ('nat', 'rdr', 'binat'):
        alignment = pfnat.align(entries, macros, kind, pf_rules[kind])
        broken = pfnat.verify_alignment(entries, macros, alignment, pf_rules[kind])
        result['kinds'][kind] = {
            'consistent': alignment['consistent'],
            'generated': alignment['generated'],
            'loaded': alignment['loaded'],
            'pair_mismatches': [
                {'nr': nr, 'pf': pf_rules[kind][nr], 'generated': entries[alignment['map'][nr][0]]['rule'],
                 'criteria': crit}
                for nr, crit in sorted(broken.items())
            ],
        }
        if not alignment['consistent'] or broken:
            result['status'] = 'inconsistent'
    return result


def selftest():
    """ compatibility check of this installation (0.9): every dependency the resolver relies on """
    checks = []

    def add(name, result, detail=''):
        checks.append({'name': name, 'result': result, 'detail': detail})

    try:
        with open(FW_LOG_VOLT, 'r', encoding='utf-8', errors='replace') as fh:
            native = NATIVE_MARKER in fh.read()
    except OSError:
        native = False
    if native:
        # the core loads extension scripts of the live log itself
        _code, version = run(['opnsense-version', '-v'], timeout=10)
        add('opnsense_version', 'ok', version.strip() or 'unknown')
        add('live_log_hook', 'ok', 'core extension point')
        add('extension_script', 'ok' if os.path.isfile(EXTENSION_JS) else 'error', EXTENSION_JS)
    elif os.path.isfile(PATCH_SCRIPT):
        # compatibility mode: one-line include in fw_log.volt, restored after updates
        code, output = run(['/bin/sh', PATCH_SCRIPT, 'status'], timeout=10)
        status = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
        add('opnsense_version', 'ok' if status.get('series_tested') == 'yes' else 'warning',
            '%s (tested: %s)' % (status.get('version', 'unknown'), status.get('tested_series', '')))
        add('live_log_layout', 'ok' if status.get('layout') == 'ok' else 'error', status.get('layout', 'unknown'))
        add('live_log_hook', 'ok' if code == 0 else 'error', 'compatibility include %s' % status.get('hook', '?'))
        add('update_trigger', 'ok' if os.path.isfile(PKG_TRIGGER) else 'warning', PKG_TRIGGER)
    else:
        add('live_log_hook', 'error', 'core without live log extension point and no compatibility hook installed')
    add('snapshot_hook', 'ok' if os.path.isfile(PLUGIN_INC) else 'warning', PLUGIN_INC)

    code, output = run([PFCTL, '-vv', '-s', 'nat'])
    add('pf_translation_rules', 'ok' if code == 0 else 'error',
        '%d rules' % sum(len(v) for v in pfnat.parse_pfctl_rules(output).values()) if code == 0 else 'pfctl failed')
    if not os.path.isfile(RULES_DEBUG):
        add('generated_ruleset', 'error', '%s missing' % RULES_DEBUG)
    elif os.path.isfile(RULES_ERROR) and os.path.getsize(RULES_ERROR) > 0:
        add('generated_ruleset', 'warning', 'last load failed (%s)' % RULES_ERROR)
    else:
        add('generated_ruleset', 'ok', RULES_DEBUG)

    nat_map, _cached = load_nat_map()
    add('configuration_map', 'ok' if nat_map is not None else 'error',
        '%d generated lines' % len(nat_map) if nat_map is not None else 'nat_rule_map.php failed')

    verify = verify_all() if os.path.isfile(RULES_DEBUG) else {'status': 'error'}
    detail = ', '.join('%s %s/%s' % (k, v.get('loaded'), v.get('generated'))
                       for k, v in sorted(verify.get('kinds', {}).items()))
    add('alignment', {'ok': 'ok', 'inconsistent': 'warning'}.get(verify.get('status'), 'error'), detail)

    rules_mtime = mtime(RULES_DEBUG)
    store = snapshots.Store(SNAPSHOT_DIR)
    if rules_mtime is not None and not any(e['loaded_at'] == int(rules_mtime) for e in store.index()):
        take_snapshot('lookup')
    current = rules_mtime is not None and any(e['loaded_at'] == int(rules_mtime) for e in store.index())
    add('snapshots', 'ok' if current else 'warning',
        '%d periods stored, current ruleset %s' % (len(store.index()), 'recorded' if current else 'not recorded'))

    results = [c['result'] for c in checks]
    overall = 'error' if 'error' in results else 'warning' if 'warning' in results else 'ok'
    return {'status': overall, 'checks': checks}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--action', default='')
    parser.add_argument('--rulenr', default='')
    parser.add_argument('--subrulenr', default='')
    parser.add_argument('--anchor', default='')
    parser.add_argument('--interface', default='')
    parser.add_argument('--ipversion', default='')
    parser.add_argument('--proto', default='')
    parser.add_argument('--src', default='')
    parser.add_argument('--dst', default='')
    parser.add_argument('--srcport', default='')
    parser.add_argument('--dstport', default='')
    parser.add_argument('--timestamp', default='')
    args = parser.parse_args()

    # configd passes empty values as '' or the literal placeholder, normalise both
    def arg(name):
        val = getattr(args, name)
        return '' if val in (None, '-', "''") else val

    if arg('action') == 'verify':
        return verify_all()
    if arg('action') == 'snapshot':
        return take_snapshot('reload')
    if arg('action') == 'selftest':
        return selftest()

    result = {'status': 'error', 'flags': [], 'checks': [], 'candidates': []}
    kind = pfnat.ACTION_KIND.get(arg('action'))
    if kind is None and arg('action') in ('pass', 'block') and arg('anchor'):
        kind = 'filter'
    if kind is None:
        result.update(status='unsupported', message='action is not a translation')
        return result
    try:
        rulenr = int(arg('rulenr'))
    except ValueError:
        result.update(status='error', message='invalid rule number')
        return result
    result['kind'] = kind
    packet = {
        'interface': arg('interface'), 'ipversion': arg('ipversion'), 'protoname': arg('proto'),
        'src': arg('src'), 'dst': arg('dst'), 'srcport': arg('srcport'), 'dstport': arg('dstport'),
    }

    # --- staleness indicators -------------------------------------------------------------
    rules_mtime = mtime(RULES_DEBUG)
    log_ts = parse_log_timestamp(arg('timestamp'))
    result['ruleset_loaded'] = int(rules_mtime) if rules_mtime else None
    if rules_mtime is None:
        result.update(status='error', message='generated ruleset (%s) not available' % RULES_DEBUG)
        return result
    predates_reload = log_ts is not None and log_ts + RELOAD_GRACE_SECONDS < rules_mtime
    if os.path.isfile(RULES_ERROR) and os.path.getsize(RULES_ERROR) > 0:
        result['flags'].append('last_load_failed')
    # config.xml saved after the last load; whether that concerns this rule is decided per rule below
    cfg_mtime = mtime(CONFIG_XML)
    config_saved = cfg_mtime is not None and cfg_mtime > rules_mtime + RELOAD_GRACE_SECONDS

    anchor = arg('anchor')
    lookup_nr = rulenr
    if anchor:
        # inside an anchor pflog reports the anchor call as rulenr and the rule itself as subrulenr
        try:
            sub = int(arg('subrulenr'))
            if sub >= 0:
                lookup_nr = sub
        except ValueError:
            pass
        return resolve_anchor(result, anchor, kind, lookup_nr, packet)

    # --- log entry older than the active ruleset: use the ruleset of that time ----------------
    store = snapshots.Store(SNAPSHOT_DIR)
    if not any(e['loaded_at'] == int(rules_mtime) for e in store.index()):
        take_snapshot('lookup')
    if predates_reload:
        period, ambiguous = snapshots.select_period(store.timeline(), log_ts, RELOAD_GRACE_SECONDS)
        if period is not None and not ambiguous and period['loaded_at'] != int(rules_mtime):
            historical = resolve_historical(result, period, kind, lookup_nr, packet)
            if historical is not None:
                return historical
    if predates_reload:
        # no reliable ruleset of that time known: current numbers may belong to other rules
        result['flags'].append('log_predates_reload')

    # --- active pf rule ---------------------------------------------------------------------
    code, output = run([PFCTL, '-vv', '-s', 'nat'])
    if code != 0:
        result.update(status='error', message='unable to read active translation rules')
        return result
    pf_rules = pfnat.parse_pfctl_rules(output)
    pf_text = pf_rules[kind].get(lookup_nr)
    result['pf'] = {'nr': lookup_nr, 'anchor': anchor, 'text': pf_text}
    if pf_text is None:
        result.update(status='not_found', message='no active %s rule @%d' % (kind, lookup_nr))
        result['flags'].append('rule_not_loaded')
        if config_saved:
            result['flags'].append('config_changed_since_reload')
        return result

    checks = pfnat.validate_packet(pf_text, packet, table_tester)
    result['checks'] = checks
    if any(c['result'] == 'fail' for c in checks):
        result['flags'].append('packet_mismatch')

    # --- pf rule -> rules.debug line --------------------------------------------------------
    try:
        with open(RULES_DEBUG, 'r', encoding='utf-8', errors='replace') as fh:
            macros, entries = pfnat.parse_rules_debug(fh.read())
    except OSError:
        result.update(status='error', message='unable to read generated ruleset')
        return result
    alignment = pfnat.align(entries, macros, kind, pf_rules[kind])
    result['alignment'] = {k: alignment[k] for k in ('consistent', 'generated', 'loaded')}
    if not alignment['consistent']:
        result['flags'].append('alignment_inconsistent')
    position = alignment['map'].get(lookup_nr)
    if position is None:
        result.update(status='not_found', message='rule @%d not present in generated ruleset' % lookup_nr)
        if config_saved:
            result['flags'].append('config_changed_since_reload')
        return result
    entry = entries[position[0]]
    result['generated'] = {'lineno': entry['lineno'], 'line': entry['line'], 'descr': entry['descr']}

    # structural check of every aligned pair, independent of rule counting
    broken = pfnat.verify_alignment(entries, macros, alignment, pf_rules[kind])
    result['alignment']['pair_mismatches'] = len(broken)
    if lookup_nr in broken:
        result['flags'].append('pair_mismatch')
        result['pair_check'] = broken[lookup_nr]
    elif broken:
        result['flags'].append('alignment_inconsistent')

    # --- rules.debug line -> configuration item --------------------------------------------
    nat_map, _cached = load_nat_map()
    if nat_map is None:
        result.update(status='error', message='unable to map configuration')
        return result
    match = pfnat.match_config(entries, position[0], nat_map)
    result['status'] = match['status']
    result['item'] = match['item']
    result['candidates'] = match['candidates'][:10]
    apply_item_flags(result, match['item'], entry['descr'])
    if config_saved and not pfnat.unchanged_since_load(match['item'], entry):
        # the current configuration generates something else for this rule (e.g. logging toggled)
        result['flags'].append('config_changed_since_reload')
    return result


if __name__ == '__main__':
    try:
        out = main()
    except Exception as exc:  # never break the caller with a traceback
        out = {'status': 'error', 'message': 'resolver failure: %s' % type(exc).__name__, 'flags': []}
    print(json.dumps(out))
