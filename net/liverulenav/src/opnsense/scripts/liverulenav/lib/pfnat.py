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
    Pure parsing / matching logic for translation (nat, rdr, binat) rules.

    No system access happens in this module, which keeps it testable off-box.

    Background
    ----------
    pf(4) translation rules cannot carry a label, so filterlog has no rule id for
    them; only the rule number (rulenr) within the ruleset of its kind is logged.
    pf numbers nat, rdr and binat rules separately, starting at 0, and that
    numbering is what `pfctl -vv -s nat` prints as "@<nr>".

    Resolution chain:
        log entry (action, rulenr)
          -> active pf rule "@rulenr" of that kind          (pfctl -vv -s nat)
          -> generating line in /tmp/rules.debug            (expansion aware alignment)
          -> configuration item that generates that line    (exact text match, see nat_rule_map.php)
"""
import ipaddress
import re
import socket

# first keyword of a translation rule -> pf ruleset it is numbered in
_KIND_KEYWORDS = {
    'nat': 'nat',
    'nat-anchor': 'nat',
    'rdr': 'rdr',
    'rdr-anchor': 'rdr',
    'binat': 'binat',
    'binat-anchor': 'binat',
}

# filterlog action -> ruleset kind
ACTION_KIND = {'nat': 'nat', 'rdr': 'rdr', 'binat': 'binat'}

_MACRO_RE = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"(.*)"\s*$')
_PFCTL_RULE_RE = re.compile(r'^@(\d+)\s+(.*\S)\s*$')
_UNARY_PORT_OPS = {'=', '!=', '<', '<=', '>', '>='}
_BINARY_PORT_OPS = {'<>', '><', ':'}


def normalize(text):
    """ collapse whitespace, used for all text comparisons """
    return ' '.join((text or '').split())


def rule_kind(text):
    """ return translation kind (nat, rdr, binat) of a rule text or None """
    tokens = (text or '').split()
    if not tokens:
        return None
    first = tokens[1] if tokens[0] == 'no' and len(tokens) > 1 else tokens[0]
    return _KIND_KEYWORDS.get(first)


def split_comment(line):
    """ split a rules.debug line into (rule text, description) """
    if '#' in line:
        rule, descr = line.split('#', 1)
        return rule.strip(), descr.strip()
    return line.strip(), ''


# ---------------------------------------------------------------------------
# pfctl output
# ---------------------------------------------------------------------------

def parse_pfctl_rules(output):
    """ parse `pfctl -vv -s nat` output
        :return: dict kind -> dict nr -> rule text
    """
    result = {'nat': {}, 'rdr': {}, 'binat': {}}
    for line in (output or '').splitlines():
        match = _PFCTL_RULE_RE.match(line)
        if match:
            text = match.group(2)
            kind = rule_kind(text)
            if kind is not None:
                result[kind][int(match.group(1))] = text
    return result


# ---------------------------------------------------------------------------
# rules.debug
# ---------------------------------------------------------------------------

def parse_rules_debug(content):
    """ parse the translation part of a generated ruleset (/tmp/rules.debug)
        :return: (macros, entries) where entries is a list of dicts in file order
    """
    macros = {}
    entries = []
    for lineno, raw in enumerate((content or '').splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith('#'):
            # empty, comment or disabled rule (generators prefix disabled rules with '#')
            continue
        macro = _MACRO_RE.match(line)
        if macro:
            macros[macro.group(1)] = macro.group(2)
            continue
        rule, descr = split_comment(line)
        kind = rule_kind(rule)
        if kind is not None:
            entries.append({
                'lineno': lineno,
                'line': normalize(line),
                'rule': normalize(rule),
                'descr': descr,
                'kind': kind,
            })
    return macros, entries


def expand_macros(text, macros, depth=0):
    """ substitute $macro references (pfctl semantics, nested macros allowed) """
    if depth > 16:
        return text

    def _sub(match):
        name = match.group(1)
        return macros[name] if name in macros else match.group(0)

    result = re.sub(r'\$([A-Za-z_][A-Za-z0-9_]*)', _sub, text)
    if result != text and '$' in result:
        return expand_macros(result, macros, depth + 1)
    return result


def _tokenize(text):
    """ split into tokens, braces and commas are separate tokens """
    return re.findall(r'[{},]|[^\s{},]+', text)


def _merge_items(tokens):
    """ merge list tokens into logical items (port operators, negation) """
    items = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == ',':
            idx += 1
            continue
        if tok in _UNARY_PORT_OPS or tok == '!':
            # "= 80", "! 10.0.0.1" -> one item
            if idx + 1 < len(tokens):
                items.append(tok + tokens[idx + 1])
                idx += 2
                continue
        if idx + 2 < len(tokens) and tokens[idx + 1] in _BINARY_PORT_OPS:
            # "0 <> 65535" -> one item
            items.append(tok + tokens[idx + 1] + tokens[idx + 2])
            idx += 3
            continue
        items.append(tok)
        idx += 1
    return items


def _is_ip_of_family(item, family):
    candidate = item.lstrip('!')
    try:
        return ipaddress.ip_network(candidate, strict=False).version == family
    except ValueError:
        return False


def expansion_count(rule_text, macros):
    """ number of pf rules a single generated rule line expands to.

        pfctl expands every {list} (interfaces, protocols, addresses, ports) into the cartesian
        product of its items, nested lists are flattened. The translation target (after "->")
        is a pool and not expanded. Address items of the wrong family are skipped by pfctl when
        the rule has an explicit address family.
    """
    text = expand_macros(rule_text, macros)
    if ' -> ' in text:
        text = text.split(' -> ', 1)[0]
    tokens = _tokenize(text)
    family = 4 if 'inet' in tokens else 6 if 'inet6' in tokens else None

    total = 1
    idx = 0
    while idx < len(tokens):
        if tokens[idx] != '{':
            idx += 1
            continue
        context = tokens[idx - 1] if idx > 0 else ''
        # collect the (possibly nested) list
        depth = 0
        inner = []
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == '{':
                depth += 1
            elif tok == '}':
                depth -= 1
                if depth == 0:
                    break
            else:
                inner.append(tok)
            idx += 1
        idx += 1
        items = _merge_items(inner)
        if context not in ('port', 'proto', 'on') and family is not None:
            other = 6 if family == 4 else 4
            items = [item for item in items if not _is_ip_of_family(item, other)]
        total *= max(len(items), 0)
    return total


def align(entries, macros, kind, pf_rules_of_kind):
    """ map pf rule numbers of one kind to generating rules.debug entries.

        :param entries: parsed rules.debug entries
        :param macros: parsed macros
        :param kind: nat, rdr or binat
        :param pf_rules_of_kind: dict nr -> text as loaded in pf
        :return: dict with 'map' (nr -> (entry index, offset)) and 'consistent' (bool)
    """
    mapping = {}
    pos = 0
    for idx, entry in enumerate(entries):
        if entry['kind'] != kind:
            continue
        count = expansion_count(entry['rule'], macros)
        for offset in range(count):
            mapping[pos + offset] = (idx, offset)
        pos += count
    loaded = len(pf_rules_of_kind)
    consistent = pos == loaded and (loaded == 0 or max(pf_rules_of_kind) == loaded - 1)
    return {'map': mapping, 'consistent': consistent, 'generated': pos, 'loaded': loaded}


# ---------------------------------------------------------------------------
# structural pair check: pf rule vs. generating rules.debug line
# ---------------------------------------------------------------------------

def _normalize_address(token):
    """ comparable form of an address token as printed by pfctl or written by the generator """
    if token is None:
        return None
    token = re.sub(r'^<([^:>]+):\d+>$', r'<\1>', token.strip())  # pfctl -vv: <table:entries>
    try:
        net = ipaddress.ip_network(token, strict=False)
        if net.prefixlen == net.max_prefixlen:
            return str(net.network_address)
        return str(net)
    except ValueError:
        return token


def _criteria(text):
    """ structural criteria of a translation rule (macros already expanded) """
    pre, _sep, post = text.partition(' -> ')
    tokens = _tokenize(pre)
    first = tokens[1] if tokens[:1] == ['no'] else (tokens[0] if tokens else '')
    crit = {
        'kind': rule_kind(text), 'no': tokens[:1] == ['no'], 'interface': None, 'interface_not': False,
        'af': None, 'proto': None, 'anchor': None, 'target': None,
    }
    if first.endswith('-anchor'):
        idx = tokens.index(first)
        crit['anchor'] = tokens[idx + 1].strip('"') if idx + 1 < len(tokens) else None

    def _value_at(idx):
        """ single value or set of list values starting at idx, returns (value, next idx) """
        if idx < len(tokens) and tokens[idx] == '{':
            items = []
            idx += 1
            while idx < len(tokens) and tokens[idx] != '}':
                if tokens[idx] not in ('{', ','):
                    items.append(tokens[idx])
                idx += 1
            return set(items), idx + 1
        return (tokens[idx] if idx < len(tokens) else None), idx + 1

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == 'on':
            idx += 1
            if idx < len(tokens) and tokens[idx] == '!':
                crit['interface_not'] = True
                idx += 1
            crit['interface'], idx = _value_at(idx)
            continue
        if tok in ('inet', 'inet6'):
            crit['af'] = tok
        elif tok == 'proto':
            crit['proto'], idx = _value_at(idx + 1)
            continue
        idx += 1

    target_tokens = _tokenize(post)
    if target_tokens and target_tokens[0] != '{':
        crit['target'] = _normalize_address(target_tokens[0])
    return crit


def pair_check(pf_text, debug_rule, macros):
    """ verify that a pf rule can be an expansion of a generated rules.debug line.

        Independent of rule counting: catches compensating counting errors and shifted rulesets.
        :return: list of mismatching criteria names (empty when consistent)
    """
    pf = _criteria(pf_text)
    gen = _criteria(expand_macros(debug_rule, macros))
    mismatches = []
    for key in ('kind', 'no', 'anchor', 'interface_not'):
        if pf[key] != gen[key]:
            mismatches.append(key)
    if gen['interface'] is not None:
        allowed = gen['interface'] if isinstance(gen['interface'], set) else {gen['interface']}
        if pf['interface'] not in allowed:
            mismatches.append('interface')
    if gen['af'] is not None and pf['af'] != gen['af']:
        mismatches.append('af')
    if gen['proto'] is not None:
        allowed = gen['proto'] if isinstance(gen['proto'], set) else {gen['proto']}
        if pf['proto'] not in allowed:
            mismatches.append('proto')
    if gen['target'] is not None and pf['target'] is not None and gen['target'] != pf['target']:
        mismatches.append('target')
    return mismatches


def verify_alignment(entries, macros, alignment, pf_rules_of_kind):
    """ pair check for every aligned rule of one kind
        :return: dict nr -> mismatches for all inconsistent pairs
    """
    result = {}
    for nr, (entry_idx, _offset) in alignment['map'].items():
        if nr in pf_rules_of_kind:
            mismatches = pair_check(pf_rules_of_kind[nr], entries[entry_idx]['rule'], macros)
            if mismatches:
                result[nr] = mismatches
    return result


# ---------------------------------------------------------------------------
# pf rule vs. log packet
# ---------------------------------------------------------------------------

def parse_pf_rule(text):
    """ extract matching criteria of a (fully expanded) translation rule as printed by pfctl """
    tokens = text.split()
    if ' -> ' in text:
        tokens = text.split(' -> ', 1)[0].split()
    info = {'kind': rule_kind(text), 'negated_nat': tokens[:1] == ['no'], 'interface': None,
            'interface_not': False, 'af': None, 'proto': None,
            'from': None, 'from_port': None, 'to': None, 'to_port': None}
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == 'on' and idx + 1 < len(tokens):
            if tokens[idx + 1] == '!' and idx + 2 < len(tokens):
                info['interface_not'] = True
                info['interface'] = tokens[idx + 2]
                idx += 3
                continue
            info['interface'] = tokens[idx + 1]
            idx += 2
            continue
        if tok in ('inet', 'inet6'):
            info['af'] = 4 if tok == 'inet' else 6
        elif tok == 'proto' and idx + 1 < len(tokens):
            info['proto'] = tokens[idx + 1]
            idx += 2
            continue
        elif tok in ('from', 'to') and idx + 1 < len(tokens):
            addr = tokens[idx + 1]
            idx += 2
            if addr == '!' and idx < len(tokens):
                addr = '!' + tokens[idx]
                idx += 1
            info[tok] = addr
            if idx < len(tokens) and tokens[idx] == 'port':
                # "port = 80", "port 1024:65535", "port 1000 >< 2000"; options like "keep state" follow
                idx += 1
                if idx + 1 < len(tokens) and tokens[idx] in _UNARY_PORT_OPS:
                    take = 2
                elif idx + 2 < len(tokens) and tokens[idx + 1] in ('<>', '><'):
                    take = 3
                else:
                    take = 1
                info[tok + '_port'] = ' '.join(tokens[idx:idx + take])
                idx += take
            continue
        idx += 1
    return info


def service_port(name):
    """ port number of a numeric port or service name as printed by pfctl (e.g. isakmp) """
    if name.isdigit():
        return int(name)
    for proto in ('tcp', 'udp'):
        try:
            return socket.getservbyname(name, proto)
        except OSError:
            continue
    return None


def port_matches(spec, port):
    """ evaluate a pf port specification against a port number
        :return: True, False or None (unknown)
    """
    if spec is None:
        return True
    if port is None or port == '':
        return None
    try:
        port = int(port)
    except ValueError:
        return None
    spec = spec.strip()
    match = re.match(r'^(\d+)\s*(<>|><|:)\s*(\d+)$', spec)
    if match:
        low, op, high = int(match.group(1)), match.group(2), int(match.group(3))
        if op == ':':
            return low <= port <= high
        if op == '><':
            return low < port < high
        return port < low or port > high
    match = re.match(r'^(=|!=|<=|>=|<|>)?\s*([A-Za-z0-9\-]+)$', spec)
    if match:
        op, value = match.group(1) or '=', service_port(match.group(2))
        if value is None:
            return None
        return {'=': port == value, '!=': port != value, '<': port < value, '<=': port <= value,
                '>': port > value, '>=': port >= value}[op]
    return None


def address_matches(spec, address, table_tester=None):
    """ evaluate a pf address specification against an address
        :param table_tester: callable(table, address) -> bool|None, used for <table> lookups
        :return: True, False or None (unknown)
    """
    if spec is None or spec == 'any' or spec == 'all':
        return True
    if not address:
        return None
    negate = spec.startswith('!')
    spec = spec.lstrip('!')
    result = None
    if spec.startswith('<') and spec.endswith('>'):
        # pfctl -vv prints tables with their entry count, e.g. <PS5_IPs:2>
        table = spec[1:-1].split(':')[0]
        result = table_tester(table, address) if table_tester else None
    else:
        try:
            result = ipaddress.ip_address(address) in ipaddress.ip_network(spec, strict=False)
        except ValueError:
            # dynamic interface addresses "(if:network)", "self", ... cannot be evaluated offline
            result = None
    if result is None:
        return None
    return not result if negate else result


def validate_packet(pf_text, packet, table_tester=None):
    """ check whether a logged packet can have matched the given pf rule
        :param packet: dict with interface, ipversion, protoname, src, dst, srcport, dstport
        :return: list of checks {name, result: ok|fail|unknown, expected, actual}
    """
    info = parse_pf_rule(pf_text)
    checks = []

    def _add(name, verdict, expected, actual):
        checks.append({
            'name': name,
            'result': 'ok' if verdict is True else 'fail' if verdict is False else 'unknown',
            'expected': expected,
            'actual': actual,
        })

    if info['interface'] is not None:
        same = info['interface'] == packet.get('interface')
        verdict = (not same) if info['interface_not'] else same
        if not verdict and not re.search(r'\d$', info['interface']):
            # interface groups (no unit number) can't be resolved here
            verdict = None
        _add('interface', verdict, ('! ' if info['interface_not'] else '') + info['interface'],
             packet.get('interface'))
    if info['af'] is not None:
        actual = str(packet.get('ipversion', ''))
        _add('ipversion', str(info['af']) == actual, str(info['af']), actual)
    if info['proto'] is not None:
        actual = (packet.get('protoname') or '').lower()
        _add('protocol', info['proto'].lower() == actual if actual else None, info['proto'], actual)
    for side, field in (('from', 'src'), ('to', 'dst')):
        if info[side] not in (None, 'any', 'all'):
            _add('%s address' % side, address_matches(info[side], packet.get(field), table_tester),
                 info[side], packet.get(field))
        if info[side + '_port'] is not None:
            _add('%s port' % side, port_matches(info[side + '_port'], packet.get(field + 'port')),
                 info[side + '_port'], packet.get(field + 'port'))
    return checks


# ---------------------------------------------------------------------------
# anchors / UPnP (miniupnpd)
# ---------------------------------------------------------------------------

def parse_pfctl_numbered(output):
    """ any `pfctl -vv -s rules|nat` listing: dict nr -> text (single ruleset kind) """
    result = {}
    for line in (output or '').splitlines():
        match = _PFCTL_RULE_RE.match(line)
        if match:
            result[int(match.group(1))] = match.group(2)
    return result


def _upnp_description(label):
    """ same classification as the UPnP plugin's "Active Maps" page """
    if not label:
        return ''
    match = re.search(r'PCP [A-Z]+ ([0-9a-f]{24})$', label)
    if match:
        return 'PCP (nonce %s)' % match.group(1)
    if re.match(r'^NAT-PMP \d+ \w+$', label):
        return 'NAT-PMP'
    match = re.match(r'^pinhole-(\d+).*IGD2 pinhole$', label)
    if match:
        return 'UPnP IGDv2 IPv6 (UID %s)' % match.group(1)
    if label.startswith('UPnP IGD'):
        return label
    return 'UPnP IGD / %s' % label


def _port_value(spec):
    match = re.match(r'^=?\s*(\d+)$', (spec or '').strip())
    return match.group(1) if match else None


def parse_upnp_rule(text):
    """ details of a miniupnpd rule (anchor "miniupnpd", printed with pfctl -P)

        rdr:  rdr pass on igb0 inet proto udp from any to any port = 3074 keep state label "x" rtable 0
                  -> 172.16.10.60 port 3074
        pass: pass in quick on igb0 inet proto udp from any to 172.16.10.60 port = 3074 keep state label "x"
    """
    info = parse_pf_rule(text)
    label = re.search(r'label "([^"]*)"', text)
    label = label.group(1) if label else ''
    result = {
        'protocol': (info['proto'] or '').upper(),
        'remote': info['from'] if info['from'] not in (None, 'any') else None,
        'interface': info['interface'],
        'label': label,
        'description': _upnp_description(label),
        'internal_ip': None,
        'internal_port': None,
        'external_port': None,
    }
    first = text.split(None, 1)[0] if text.strip() else ''
    if first == 'nat' and ' -> ' in text:
        # outbound counterpart (miniupnpd "nat log quick ..."): the client is the source,
        # the target is the firewall's own external address
        result['remote'] = info['to'] if info['to'] not in (None, 'any') else None
        result['internal_ip'] = info['from'] if info['from'] not in (None, 'any') else None
        result['internal_port'] = _port_value(info['from_port'])
        target = re.match(r'\s*(\S+)(?:\s+port\s+(\d+))?', text.split(' -> ', 1)[1])
        result['external_port'] = target.group(2) if target and target.group(2) else result['internal_port']
    elif ' -> ' in text:
        target = re.match(r'\s*(\S+)(?:\s+port\s+(\d+))?', text.split(' -> ', 1)[1])
        if target:
            result['internal_ip'] = target.group(1)
            result['internal_port'] = target.group(2)
        result['external_port'] = _port_value(info['to_port'])
        if result['internal_port'] is None:
            result['internal_port'] = result['external_port']
    else:
        result['internal_ip'] = info['to'] if info['to'] not in (None, 'any') else None
        result['internal_port'] = _port_value(info['to_port'])
    return result


def parse_upnp_leases(content):
    """ miniupnpd lease file: PROTO:EXTPORT:INTADDR:INTPORT:EXPIRES:DESCRIPTION (EXPIRES 0 = permanent) """
    leases = []
    for line in (content or '').splitlines():
        parts = line.strip().split(':', 5)
        if len(parts) < 5 or not parts[1].isdigit() or not parts[3].isdigit():
            continue
        leases.append({
            'protocol': parts[0].upper(), 'external_port': parts[1], 'internal_ip': parts[2],
            'internal_port': parts[3], 'expires': int(parts[4]) if parts[4].isdigit() else None,
            'description': parts[5] if len(parts) > 5 else '',
        })
    return leases


def find_lease(leases, upnp):
    """ lease matching a parsed miniupnpd rule, None when not (or not uniquely) found """
    found = [lease for lease in leases
             if lease['protocol'] == upnp['protocol']
             and lease['internal_ip'] == upnp['internal_ip']
             and lease['internal_port'] == upnp['internal_port']
             and (upnp['external_port'] is None or lease['external_port'] == upnp['external_port'])]
    return found[0] if len(found) == 1 else None


# ---------------------------------------------------------------------------
# rules.debug line -> configuration item
# ---------------------------------------------------------------------------

def unchanged_since_load(item, entry):
    """ True when the configuration item still generates exactly the loaded rules.debug line,
        i.e. no change of this rule is pending, whatever else was saved meanwhile
    """
    return item is not None and normalize(item.get('line', '')) == normalize(entry.get('line', ''))


def match_key(line):
    """ comparison key of a generated line.

        The "log" keyword is ignored: toggling logging changes the generated text but not the
        identity of a rule, so a rule must stay identifiable between saving and applying.
    """
    rule, descr = split_comment(line or '')
    key = ' '.join(tok for tok in rule.split() if tok != 'log')
    return key + (' # ' + normalize(descr) if descr else '')


def match_config(entries, entry_idx, config_lines):
    """ find the configuration item which generated rules.debug entry entry_idx.

        :param entries: parsed rules.debug entries (all kinds, file order)
        :param entry_idx: index of the entry to resolve
        :param config_lines: list of dicts produced by nat_rule_map.php
                             {line, source, uuid, descr, prio, order, derived}
        :return: dict {status: matched|probable|ambiguous|not_found, item, candidates}
    """
    entry = entries[entry_idx]
    target = match_key(entry['line'])
    # identical lines: pf evaluates first match, positions map 1:1 in generation order
    occurrence = sum(1 for e in entries[:entry_idx] if match_key(e['line']) == target)
    occurrences = sum(1 for e in entries if match_key(e['line']) == target)

    exact = [c for c in config_lines if match_key(c.get('line')) == target]
    exact.sort(key=lambda c: (c.get('prio', 0), c.get('order', 0)))
    if exact:
        if len(exact) == 1 and occurrences == 1:
            return {'status': 'matched', 'item': exact[0], 'candidates': []}
        if len(exact) == occurrences:
            return {'status': 'matched', 'item': exact[occurrence], 'candidates': exact}
        return {'status': 'ambiguous', 'item': None, 'candidates': exact}

    # no exact match: configuration changed since the ruleset was generated (or dynamic content).
    # offer a best effort candidate by description and kind, never usable for write actions.
    fuzzy = []
    if entry['descr']:
        for cand in config_lines:
            rule, descr = split_comment(cand.get('line', ''))
            if descr == entry['descr'] and rule_kind(rule) == entry['kind']:
                fuzzy.append(cand)
    if len(fuzzy) == 1:
        return {'status': 'probable', 'item': fuzzy[0], 'candidates': fuzzy}
    if fuzzy:
        return {'status': 'ambiguous', 'item': None, 'candidates': fuzzy}
    return {'status': 'not_found', 'item': None, 'candidates': []}
