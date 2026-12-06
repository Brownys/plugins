<?php

/*
 * Copyright (C) 2026 Stephan Brauny
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * Emit every translation rule line the current configuration generates, attributed to the
 * configuration item (model + uuid) it originates from.
 *
 * The lines are produced by the very same generator classes filter_configure_sync() uses
 * (via a cloned, initialized \OPNsense\Firewall\Plugin), so a line in /tmp/rules.debug can be
 * attributed by exact text comparison instead of heuristics. Registration mirrors
 * filter_configure_sync() / pf_firewall() of OPNsense 26.7.
 *
 * Read-only: nothing is written, no ruleset is loaded.
 *
 * Output: JSON list of {line, source, uuid, descr, prio, order, derived}
 */

require_once('config.inc');
require_once('util.inc');
require_once('interfaces.inc');
require_once('filter.inc');
require_once('plugins.inc');

/**
 * render the translation rules a registration callback produces on a pristine plugin copy
 * @return array list of active (non comment) rule lines
 */
function lnav_render($base, callable $register)
{
    $fw = clone $base;
    $register($fw);
    $lines = [];
    foreach (explode("\n", $fw->outputNatRules()) as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#') {
            /* priority headers and disabled rules (prefixed with #) */
            continue;
        }
        $lines[] = $line;
    }
    return $lines;
}

/**
 * active (non comment) lines of one registered rule object
 * @return array
 */
function lnav_rule_lines($rule)
{
    $lines = [];
    foreach (explode("\n", (string)$rule) as $line) {
        $line = trim($line);
        if ($line !== '' && $line[0] !== '#') {
            $lines[] = $line;
        }
    }
    return $lines;
}

/**
 * kind of a translation line (nat, rdr, binat)
 */
function lnav_kind($line)
{
    $tokens = preg_split('/\s+/', $line);
    $first = ($tokens[0] ?? '') === 'no' ? ($tokens[1] ?? '') : ($tokens[0] ?? '');
    return explode('-', $first)[0];
}

function lnav_add(&$result, &$order, $lines, $source, $prio, $uuid, $descr, $primary_kind = null, $ref = null)
{
    foreach ($lines as $line) {
        $result[] = [
            /* configuration page of generated rules (Rule "#ref"), e.g. ui/captiveportal#edit=<uuid> */
            'ref' => !empty($ref) ? (string)$ref : null,
            'line' => $line,
            'source' => $source,
            'uuid' => $uuid,
            'descr' => trim((string)$descr),
            'prio' => $prio,
            'order' => $order++,
            /* e.g. nat reflection rules generated on behalf of a port forward */
            'derived' => $primary_kind !== null && lnav_kind($line) !== $primary_kind,
        ];
    }
}

$result = [];
$order = 0;
$base = filter_core_get_initialized_plugin_system();
$outbound_mode = $config['nat']['outbound']['mode'] ?? '';
$manual_outbound = in_array($outbound_mode, ['advanced', 'hybrid']);
$mdlFilter = new OPNsense\Firewall\Filter();

/* MVC source nat (pf_firewall, prio 50) */
if ($manual_outbound) {
    foreach ($mdlFilter->snatrules->rule->sortedBy(['sequence']) as $rule) {
        $conf = $rule->serialize();
        $lines = lnav_render($base, function ($fw) use ($conf) {
            $fw->registerSourceNatRule(50, $conf);
        });
        lnav_add($result, $order, $lines, 'snat', 50, $rule->getAttributes()['uuid'], $conf['descr'] ?? '', 'nat');
    }
}

/* MVC NPTv6 (pf_firewall, prio 50) */
foreach ($mdlFilter->npt->rule->sortedBy(['sequence']) as $rule) {
    $conf = $rule->serialize();
    $lines = lnav_render($base, function ($fw) use ($conf) {
        $fw->registerNptRule(50, $conf);
    });
    lnav_add($result, $order, $lines, 'npt', 50, $rule->getAttributes()['uuid'], $conf['descr'] ?? '', 'binat');
}

/* legacy manual outbound rules (prio 100) */
if ($manual_outbound) {
    foreach ($config['nat']['outbound']['rule'] ?? [] as $idx => $rule) {
        if (!is_array($rule)) {
            continue;
        }
        $lines = lnav_render($base, function ($fw) use ($rule) {
            $fw->registerSourceNatRule(100, $rule);
        });
        $uuid = $rule['@attributes']['uuid'] ?? null;
        lnav_add($result, $order, $lines, 'legacy_snat', 100, $uuid, $rule['descr'] ?? '', 'nat');
    }
}

/* automatic outbound rules (prio 200), same construction as filter_configure_sync() */
foreach (filter_auto_source_nat($base) as $interface => $networks) {
    foreach ([500, null] as $dstport) {
        $rule = [
            'descr' => 'Automatic outbound rule',
            'destination' => ['any' => true],
            'dstport' => $dstport,
            'interface' => $interface,
            'ipprotocol' => 'inet',
            'log' => !empty($config['syslog']['logoutboundnat']),
            'staticnatport' => !empty($dstport),
        ];
        foreach ($networks as $network => $unused) {
            $rule['source'] = ['network' => $network];
            $lines = lnav_render($base, function ($fw) use ($rule) {
                $fw->registerSourceNatRule(200, $rule);
            });
            lnav_add($result, $order, $lines, 'auto_snat', 200, null, $rule['descr'], 'nat');
        }
    }
}

/* anti-lockout destination nat exceptions (prio 300) */
foreach (filter_auto_destination_nat() as $rule) {
    $lines = lnav_render($base, function ($fw) use ($rule) {
        $fw->registerDestinationNatRule(300, $rule);
    });
    lnav_add($result, $order, $lines, 'auto_dnat', 300, null, $rule['descr'] ?? '', 'rdr');
}

/* MVC one-to-one (pf_firewall, prio 500) */
foreach ($mdlFilter->onetoone->rule->sortedBy(['sequence']) as $rule) {
    $conf = $rule->serialize();
    $lines = lnav_render($base, function ($fw) use ($conf) {
        $fw->registerStaticNatRule(500, $conf);
    });
    lnav_add($result, $order, $lines, 'onetoone', 500, $rule->getAttributes()['uuid'], $conf['descr'] ?? '', 'binat');
}

/* MVC destination nat / port forwards (prio 600) */
foreach ((new OPNsense\Firewall\DNat())->rule->sortedBy(['sequence']) as $rule) {
    $node = $rule->getNodeContent();
    $node['local-port'] = $rule->{'local-port'}->normalizedPort();
    $lines = lnav_render($base, function ($fw) use ($node) {
        $fw->registerDestinationNatRule(600, $node);
    });
    lnav_add($result, $order, $lines, 'dnat', 600, $rule->getAttributes()['uuid'], $node['descr'] ?? '', 'rdr');
}

/*
 * Everything else registered by plugins (captive portal, ...): run the plugin hooks on a copy and keep
 * the lines not yet attributed above (multiset difference, identical lines may legitimately repeat).
 * The registered rule objects are read to keep their "#ref" (configuration page); Plugin keeps them
 * private, so this falls back to plain text output when the internals differ.
 */
$known = [];
foreach ($result as $item) {
    $known[$item['line']] = ($known[$item['line']] ?? 0) + 1;
}
$plugin_rules = null;
try {
    $fw = clone $base;
    plugins_firewall($fw);
    $prop = new \ReflectionProperty(get_class($fw), 'natRules');
    $prop->setAccessible(true);
    $natRules = $prop->getValue($fw);
    ksort($natRules);
    $plugin_rules = [];
    foreach ($natRules as $prio => $ruleset) {
        foreach ($ruleset as $rule) {
            $plugin_rules[] = [$prio, $rule, lnav_rule_lines($rule)];
        }
    }
} catch (\Throwable $e) {
    $plugin_rules = null;
}
try {
    if ($plugin_rules === null) {
        $plugin_rules = [];
        foreach (lnav_render($base, function ($fw) {
            plugins_firewall($fw);
        }) as $line) {
            $plugin_rules[] = [0, null, [$line]];
        }
    }
    foreach ($plugin_rules as [$prio, $rule, $lines]) {
        foreach ($lines as $line) {
            if (!empty($known[$line])) {
                $known[$line]--;
                continue;
            }
            $descr = strpos($line, '#') !== false ? trim(substr($line, strpos($line, '#') + 1)) : '';
            $ref = $rule !== null && method_exists($rule, 'getRef') ? $rule->getRef() : null;
            lnav_add($result, $order, [$line], 'plugin', $prio, null, $descr, null, $ref);
        }
    }
} catch (\Throwable $e) {
    /* plugin attribution is best effort only */
}

echo json_encode($result);
