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

namespace OPNsense\LiveRuleNav\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\FieldTypes\JsonAuditField;
use OPNsense\Base\UserException;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Core\SanitizeFilter;
use OPNsense\Core\Type;
use OPNsense\Firewall\DNat;
use OPNsense\Firewall\Filter;

/**
 * Resolve a firewall live log entry to the configuration rule responsible for it.
 *
 * GET  /api/liverulenav/resolve/lookup?action=..&rulenr=..&...   resolve (read-only)
 * POST /api/liverulenav/resolve/set_log                            toggle logging of the resolved rule
 *
 * set_log never trusts the client: the log entry is resolved again server side and the change is only
 * made when that yields an unambiguous, validated, current match of the posted rule (FR-08, AC-12).
 * Changes are saved only; applying uses the firewall's own apply endpoint (FR-04).
 */
class ResolveController extends ApiControllerBase
{
    /**
     * Callers pass the result of a literal gettext call (so opnsense/lang extracts the text). When the core
     * catalog does not translate a text yet, the optional plugin catalog (liverulenav.mo) is used.
     */
    private function t(string $text): string
    {
        static $bound = null;
        if ($bound === null) {
            $bound = is_dir('/usr/local/share/locale') && bindtextdomain('liverulenav', '/usr/local/share/locale');
            $bound && bind_textdomain_codeset('liverulenav', 'UTF-8');
        }
        return $bound ? dgettext('liverulenav', $text) : $text;
    }

    /**
     * translated label of a rule field or rule type, literal gettext() calls for extraction
     */
    private function label(string $text): string
    {
        $labels = [
            'Action' => gettext('Action'),
            'Interface' => gettext('Interface'),
            'Direction' => gettext('Direction'),
            'TCP/IP Version' => gettext('TCP/IP Version'),
            'Protocol' => gettext('Protocol'),
            'Source' => gettext('Source'),
            'Source port' => gettext('Source port'),
            'Destination' => gettext('Destination'),
            'Destination port' => gettext('Destination port'),
            'Translation / target' => gettext('Translation / target'),
            'Target port' => gettext('Target port'),
            'Static Port' => gettext('Static Port'),
            'Do not NAT' => gettext('Do not NAT'),
            'Type' => gettext('Type'),
            'External network' => gettext('External network'),
            'NAT reflection' => gettext('NAT reflection'),
            'Internal prefix' => gettext('Internal prefix'),
            'External prefix' => gettext('External prefix'),
            'Track interface' => gettext('Track interface'),
            'Redirect target IP' => gettext('Redirect target IP'),
            'Redirect target port' => gettext('Redirect target port'),
            'No RDR (NOT)' => gettext('No RDR (NOT)'),
            'Firewall rule' => gettext('Firewall rule'),
            'Floating rule' => gettext('Floating rule'),
            'Firewall rule (legacy)' => gettext('Firewall rule (legacy)'),
            'Source NAT' => gettext('Source NAT'),
            'Source NAT (legacy)' => gettext('Source NAT (legacy)'),
            'Automatic source NAT' => gettext('Automatic source NAT'),
            'Anti-lockout (automatic)' => gettext('Anti-lockout (automatic)'),
            'One-to-One NAT' => gettext('One-to-One NAT'),
            'NPTv6' => gettext('NPTv6'),
            'Destination NAT' => gettext('Destination NAT'),
            'Plugin generated rule' => gettext('Plugin generated rule'),
            'System generated rule' => gettext('System generated rule'),
            'UPnP (dynamic)' => gettext('UPnP (dynamic)'),
            'Anchor rule (dynamic)' => gettext('Anchor rule (dynamic)'),
            'Internal client' => gettext('Internal client'),
            'Internal port' => gettext('Internal port'),
            'External port' => gettext('External port'),
            'Remote host' => gettext('Remote host'),
            'Anchor' => gettext('Anchor'),
        ];
        return $this->t($labels[$text] ?? $text);
    }

    /**
     * configuration sources of rules, keyed by the source names emitted by nat_rule_map.php
     */
    private const SOURCES = [
        'filter' => [
            'model' => Filter::class,
            'ref' => 'rules.rule',
            'api' => '/api/firewall/filter',
            'page' => '/ui/firewall/filter',
            'fields' => [
                ['action', 'Action', 'text'],
                ['interface', 'Interface', 'text'],
                ['direction', 'Direction', 'text'],
                ['ipprotocol', 'TCP/IP Version', 'text'],
                ['protocol', 'Protocol', 'text'],
                ['source_net', 'Source', 'text'],
                ['source_port', 'Source port', 'text'],
                ['destination_net', 'Destination', 'text'],
                ['destination_port', 'Destination port', 'text'],
            ],
            'description' => 'description',
            'enabled' => 'enabled',
        ],
        'snat' => [
            'model' => Filter::class,
            'ref' => 'snatrules.rule',
            'api' => '/api/firewall/source_nat',
            'page' => '/ui/firewall/source_nat',
            'fields' => [
                ['interface', 'Interface', 'text'],
                ['ipprotocol', 'TCP/IP Version', 'text'],
                ['protocol', 'Protocol', 'text'],
                ['source_net', 'Source', 'text'],
                ['source_port', 'Source port', 'text'],
                ['destination_net', 'Destination', 'text'],
                ['destination_port', 'Destination port', 'text'],
                ['target', 'Translation / target', 'text'],
                ['target_port', 'Target port', 'text'],
                ['staticnatport', 'Static Port', 'bool'],
                ['nonat', 'Do not NAT', 'bool'],
            ],
            'description' => 'description',
            'enabled' => 'enabled',
        ],
        'onetoone' => [
            'model' => Filter::class,
            'ref' => 'onetoone.rule',
            'api' => '/api/firewall/one_to_one',
            'page' => '/ui/firewall/one_to_one',
            'fields' => [
                ['interface', 'Interface', 'text'],
                ['type', 'Type', 'text'],
                ['external', 'External network', 'text'],
                ['source_net', 'Source', 'text'],
                ['destination_net', 'Destination', 'text'],
                ['natreflection', 'NAT reflection', 'text'],
            ],
            'description' => 'description',
            'enabled' => 'enabled',
        ],
        'npt' => [
            'model' => Filter::class,
            'ref' => 'npt.rule',
            'api' => '/api/firewall/npt',
            'page' => '/ui/firewall/npt',
            'fields' => [
                ['interface', 'Interface', 'text'],
                ['source_net', 'Internal prefix', 'text'],
                ['destination_net', 'External prefix', 'text'],
                ['trackif', 'Track interface', 'text'],
            ],
            'description' => 'description',
            'enabled' => 'enabled',
        ],
        'dnat' => [
            'model' => DNat::class,
            'ref' => 'rule',
            'api' => '/api/firewall/d_nat',
            'page' => '/ui/firewall/d_nat',
            'fields' => [
                ['interface', 'Interface', 'text'],
                ['ipprotocol', 'TCP/IP Version', 'text'],
                ['protocol', 'Protocol', 'text'],
                ['source.network', 'Source', 'text'],
                ['destination.network', 'Destination', 'text'],
                ['destination.port', 'Destination port', 'text'],
                ['target', 'Redirect target IP', 'text'],
                ['local-port', 'Redirect target port', 'text'],
                ['nordr', 'No RDR (NOT)', 'bool'],
                ['natreflection', 'NAT reflection', 'text'],
            ],
            'description' => 'descr',
            'disabled' => 'disabled',
        ],
    ];

    /**
     * labels of rule types (translated at runtime)
     */
    private function typeLabel(string $source, bool $translate = true): string
    {
        $labels = [
            'filter' => 'Firewall rule',
            'floating' => 'Floating rule',
            'legacy_filter' => 'Firewall rule (legacy)',
            'snat' => 'Source NAT',
            'legacy_snat' => 'Source NAT (legacy)',
            'auto_snat' => 'Automatic source NAT',
            'auto_dnat' => 'Anti-lockout (automatic)',
            'onetoone' => 'One-to-One NAT',
            'npt' => 'NPTv6',
            'dnat' => 'Destination NAT',
            'plugin' => 'Plugin generated rule',
            'system' => 'System generated rule',
            'upnp' => 'UPnP (dynamic)',
            'anchor' => 'Anchor rule (dynamic)',
        ];
        if (!isset($labels[$source])) {
            return $source;
        }
        /* untranslated for configuration history and audit entries */
        return $translate ? $this->label($labels[$source]) : $labels[$source];
    }

    /**
     * Validate request parameters, return null when not acceptable.
     * All values end up as configd parameters, only a strict character set is accepted.
     */
    private function readParameters(bool $post = false): ?array
    {
        $read = function (string $name) use ($post) {
            return $post ? $this->request->getPost($name) : $this->request->getQuery($name);
        };
        $patterns = [
            'action' => '/^(pass|block|nat|rdr|binat)$/',
            /* empty for packets pf drops without a rule (reason fragment, state mismatch, ...) */
            'rulenr' => '/^(-1|\d{1,7})?$/',
            'subrulenr' => '/^(-1|\d{1,7})?$/',
            'anchorname' => '/^[A-Za-z0-9_.\/*\-]{0,64}$/',
            'rid' => '/^[0-9a-fA-F\-]{0,40}$/',
            'interface' => '/^[A-Za-z0-9_.\-]{1,32}$/',
            'ipversion' => '/^(4|6)?$/',
            'protoname' => '/^[A-Za-z0-9\-]{0,16}$/',
            'srcport' => '/^\d{0,5}$/',
            'dstport' => '/^\d{0,5}$/',
            '__timestamp__' => '/^[A-Za-z0-9:.\-T ]{0,40}$/',
        ];
        $result = [];
        foreach ($patterns as $name => $pattern) {
            $value = $read($name);
            $value = is_string($value) ? trim($value) : '';
            if (!preg_match($pattern, $value)) {
                return null;
            }
            $result[$name] = $value;
        }
        foreach (['src', 'dst'] as $name) {
            $value = $read($name);
            $value = is_string($value) ? trim($value) : '';
            if ($value !== '' && filter_var($value, FILTER_VALIDATE_IP) === false) {
                return null;
            }
            $result[$name] = $value;
        }
        return $result;
    }

    /**
     * render configuration item details, null when the item does not exist (anymore)
     */
    private function ruleDetails(string $source, string $uuid): ?array
    {
        if (!isset(self::SOURCES[$source]) || !Type::isUUID($uuid)) {
            return null;
        }
        $spec = self::SOURCES[$source];
        $mdl = new $spec['model']();
        $base = $spec['ref'] . '.' . $uuid;
        $node = $mdl->getNodeByReference($base);
        if ($node === null) {
            return null;
        }
        $value = function (string $path, bool $describe = true) use ($mdl, $base) {
            $field = $mdl->getNodeByReference($base . '.' . $path);
            if ($field === null) {
                return null;
            }
            return $describe ? (string)$field->getDescription() : (string)$field;
        };

        $fields = [];
        foreach ($spec['fields'] as [$path, $label, $type]) {
            $raw = $value($path, $type !== 'bool');
            if ($raw === null || ($raw === '' && $type !== 'bool')) {
                continue;
            }
            if ($type === 'bool') {
                $raw = !empty($raw) ? $this->t(gettext('Enabled')) : $this->t(gettext('Disabled'));
            }
            $fields[] = ['label' => $this->label($label), 'value' => $raw];
        }

        if (isset($spec['enabled'])) {
            $enabled = !empty($value($spec['enabled'], false));
        } else {
            $enabled = empty($value($spec['disabled'], false));
        }
        $interfaces = array_filter(explode(',', (string)$value('interface', false)));

        return [
            'uuid' => $uuid,
            'description' => trim((string)$value($spec['description'], false)),
            'enabled' => $enabled,
            'log' => !empty($value('log', false)),
            'fields' => $fields,
            'floating' => $source === 'filter' && count($interfaces) != 1,
        ];
    }

    /**
     * is a gui page accessible for the current user
     */
    private function canAccess(string $page): bool
    {
        return (new ACL())->isPageAccessible($this->getUserName(), $page);
    }

    /**
     * attach details, links and permissions for a resolved source/uuid
     */
    private function decorate(array &$result, ?string $source, ?string $uuid, ?string $search = null): void
    {
        $result['origin'] = $source;
        $result['rule_type'] = $source !== null ? $this->typeLabel($source) : null;
        $result['links'] = [];
        $page = null;
        if (in_array($source, ['snat', 'legacy_snat', 'auto_snat'], true)) {
            $page = self::SOURCES['snat']['page'];
        } elseif ($source === 'auto_dnat') {
            $page = self::SOURCES['dnat']['page'];
        } elseif (isset(self::SOURCES[$source ?? ''])) {
            $page = self::SOURCES[$source]['page'];
        }
        if ($page === null) {
            return;
        }
        if (!$this->canAccess($page)) {
            /* the user may see the log, but not the rule configuration */
            $result['flags'][] = 'no_privilege';
            return;
        }
        $result['links']['list'] = $page;
        if ($uuid !== null && Type::isUUID($uuid) && isset(self::SOURCES[$source])) {
            $details = $this->ruleDetails($source, $uuid);
            if ($details === null) {
                $result['flags'][] = 'rule_removed';
                return;
            }
            $result['rule'] = $details;
            if ($details['floating']) {
                $result['rule_type'] = $this->typeLabel('floating');
            }
            $result['links']['rule'] = $source === 'filter'
                ? '/ui/diagnostics/firewall/rule_lookup?rid=' . rawurlencode($uuid)
                : $page . '#search=' . rawurlencode($uuid);
        } elseif (!empty($search)) {
            $result['links']['rule'] = $page . '#search=' . rawurlencode($search);
        }
    }

    /**
     * local gui uri from a rule "#ref" (e.g. "ui/captiveportal#edit=<uuid>"), null when not a plain local path
     */
    private function localUri(?string $ref): ?string
    {
        $ref = ltrim(trim((string)$ref), '/');
        if (
            $ref === '' || strpos($ref, '//') !== false || strpos($ref, '..') !== false ||
            !preg_match('/^[A-Za-z0-9_\-\/]+(\.php)?([?#][A-Za-z0-9_\-=&%.:#\/]*)?$/', $ref)
        ) {
            return null;
        }
        if (class_exists(SanitizeFilter::class)) {
            /* same sanitizing the core rule_lookup redirect applies */
            $clean = (new SanitizeFilter())->sanitize('/' . $ref, 'local_uri');
            return is_string($clean) && $clean !== '' ? $clean : null;
        }
        return '/' . $ref;
    }

    /**
     * Link the configuration that makes the system generate a rule (FR-06):
     * the outbound nat mode, the anti-lockout setting or the page a plugin references.
     * Rules derived from a configured rule (nat reflection) are linked to that rule already.
     */
    private function parentLink(array &$result, ?array $item, ?string $ref = null): void
    {
        if (!empty($item['derived'])) {
            $result['derived'] = true;
            return;
        }
        $source = $item['source'] ?? ($result['origin'] ?? '');
        $parent = null;
        $label = null;
        if ($source === 'auto_snat') {
            $parent = self::SOURCES['snat']['page'];
            $label = $this->t(gettext('Outbound NAT mode (Firewall: NAT: Source NAT)'));
        } elseif ($source === 'auto_dnat') {
            $parent = '/system_advanced_firewall.php';
            $label = $this->t(gettext('Anti-lockout (Firewall: Settings: Advanced)'));
        } else {
            $parent = $this->localUri($ref ?? ($item['ref'] ?? null));
            $label = $this->t(gettext('Configuration of the generating component'));
        }
        if ($parent === null) {
            return;
        }
        if ($this->canAccess(preg_split('/#/', $parent)[0])) {
            $result['links']['parent'] = $parent;
            $result['parent_label'] = $label;
        }
    }

    /**
     * rule like presentation of a UPnP / PCP port mapping (FR-07)
     */
    private function decorateUpnp(array &$result): void
    {
        $result['links'] = [];
        foreach (['rule' => '/status_upnp.php', 'list' => '/services_upnp.php'] as $name => $page) {
            if ($this->canAccess($page)) {
                $result['links'][$name] = $page;
            }
        }
        $upnp = $result['upnp'] ?? null;
        if (!is_array($upnp)) {
            return;
        }
        $fields = [];
        $labels = [
            'internal_ip' => 'Internal client',
            'internal_port' => 'Internal port',
            'external_port' => 'External port',
            'protocol' => 'Protocol',
            'remote' => 'Remote host',
            'interface' => 'Interface',
            'anchor' => 'Anchor',
        ];
        foreach ($labels as $key => $label) {
            if (isset($upnp[$key]) && is_scalar($upnp[$key]) && (string)$upnp[$key] !== '') {
                $fields[] = ['label' => $this->label($label), 'value' => (string)$upnp[$key], 'key' => $key];
            }
        }
        $result['rule'] = [
            'uuid' => null,
            'description' => trim((string)($upnp['description'] ?? '')),
            'enabled' => true,
            'log' => null,
            'fields' => $fields,
            'expires' => isset($upnp['expires']) ? (int)$upnp['expires'] : null,
            'lease_found' => !empty($upnp['lease_found']),
            'client' => (string)($upnp['internal_ip'] ?? ''),
        ];
    }

    /**
     * presentation of a rule that is not part of the MVC filter model (legacy or system generated)
     */
    private function nonMvcDetails(array $rule): array
    {
        $fields = [];
        $labels = [
            'type' => 'Action',
            'interface' => 'Interface',
            'direction' => 'Direction',
            'ipprotocol' => 'TCP/IP Version',
            'protocol' => 'Protocol',
        ];
        foreach ($labels as $key => $label) {
            if (isset($rule[$key]) && is_scalar($rule[$key]) && (string)$rule[$key] !== '') {
                $fields[] = ['label' => $this->label($label), 'value' => (string)$rule[$key]];
            }
        }
        return [
            'uuid' => null,
            'description' => trim((string)($rule['description'] ?? ($rule['descr'] ?? ''))),
            'enabled' => true,
            'log' => !empty($rule['log']),
            'fields' => $fields,
        ];
    }

    /**
     * resolve filter (pass/block) entries, these carry a rule id (label) in the log
     */
    private function resolveFilter(array $params): array
    {
        $rid = $params['rid'];
        $result = ['status' => 'not_found', 'flags' => [], 'checks' => [], 'kind' => 'filter'];
        /* PF rule number as logged (FR-02), the rule itself is identified by its id */
        $result['pf'] = [
            'nr' => ctype_digit($params['rulenr']) ? (int)$params['rulenr'] : null,
            'anchor' => $params['anchorname'],
            'text' => null,
        ];
        if ($rid === '' || $rid === '0') {
            $result['message'] = $this->t(gettext('Log entry carries no rule id.'));
            return $result;
        }
        if (Type::isUUID($rid) && $this->ruleDetails('filter', $rid) !== null) {
            $this->decorate($result, 'filter', $rid);
            $result['status'] = in_array('rule_removed', $result['flags']) ? 'not_found' : 'matched';
            return $result;
        }
        /*
         * not an MVC rule: legacy rule (uuid) or rule hash of an automatically generated rule,
         * both are listed by the core including the page they are configured on ("ref").
         */
        $rules = json_decode((new Backend())->configdpRun('filter list non_mvc_rules', ['filter']), true) ?? [];
        foreach ($rules as $rule) {
            if (is_array($rule) && ($rule['uuid'] ?? '') === $rid) {
                $legacy = Type::isUUID($rid);
                $result['status'] = 'matched';
                $result['origin'] = $legacy ? 'legacy_filter' : 'system';
                $result['rule_type'] = $this->typeLabel($result['origin']);
                if (!$legacy) {
                    $result['flags'][] = 'auto_generated';
                }
                $result['rule'] = $this->nonMvcDetails($rule);
                $result['links'] = [];
                if ($this->canAccess('/ui/diagnostics/firewall/rule_lookup')) {
                    $result['links']['rule'] = '/ui/diagnostics/firewall/rule_lookup?rid=' . rawurlencode($rid);
                }
                if (!$legacy) {
                    $this->parentLink($result, null, is_string($rule['ref'] ?? null) ? $rule['ref'] : null);
                }
                return $result;
            }
        }
        $result['flags'][] = 'rule_removed';
        $result['message'] = $this->t(gettext('Rule id not present in the current ruleset.'));
        return $result;
    }

    /**
     * resolve translation (nat/rdr/binat) entries via configd
     */
    private function resolveTranslation(array $params): array
    {
        $args = [
            $params['action'], $params['rulenr'], $params['subrulenr'], $params['anchorname'],
            $params['interface'], $params['ipversion'], $params['protoname'], $params['src'],
            $params['dst'], $params['srcport'], $params['dstport'], $params['__timestamp__'],
        ];
        /* configd drops empty arguments, use a placeholder the resolver maps back to empty */
        $args = array_map(fn($arg) => $arg === '' ? '-' : $arg, $args);
        $response = json_decode((new Backend())->configdpRun('liverulenav resolve nat', $args), true);
        if (!is_array($response)) {
            return ['status' => 'error', 'flags' => [], 'message' => $this->t(gettext('Resolver did not respond.'))];
        }

        $item = $response['item'] ?? null;
        unset($response['item']);
        $response['flags'] = $response['flags'] ?? [];
        if (in_array($response['origin'] ?? null, ['upnp', 'anchor'], true) || $response['status'] === 'dynamic') {
            /* created at runtime inside an anchor (FR-07), nothing to edit in the configuration */
            $response['origin'] = $response['origin'] ?? 'anchor';
            $response['rule_type'] = $this->typeLabel($response['origin']);
            if ($response['origin'] === 'upnp') {
                $this->decorateUpnp($response);
            }
            return $response;
        }
        if (is_array($item)) {
            $source = $item['source'] ?? null;
            /* a grid search for "Automatic outbound rule" etc. finds nothing, only search configured rules */
            $search = !empty($item['descr']) && !in_array($source, ['auto_snat', 'auto_dnat', 'plugin'], true)
                ? $item['descr'] : null;
            $this->decorate($response, $source, $item['uuid'] ?? null, $search);
            if (!empty($item['derived']) || in_array($source, ['auto_snat', 'auto_dnat', 'plugin'], true)) {
                $this->parentLink($response, $item);
            }
        } elseif (!empty($response['generated'])) {
            /* present in the active ruleset but not produced by any configuration item */
            $response['origin'] = 'system';
            $response['rule_type'] = $this->typeLabel('system');
        }
        $candidates = [];
        foreach ($response['candidates'] ?? [] as $cand) {
            $candidates[] = [
                'uuid' => $cand['uuid'] ?? null,
                'descr' => $cand['descr'] ?? '',
                'rule_type' => $this->typeLabel($cand['source'] ?? ''),
            ];
        }
        $response['candidates'] = $candidates;
        return $response;
    }

    /**
     * resolve a log entry and decide whether it may be changed
     */
    private function resolve(array $params): array
    {
        if (in_array($params['rulenr'], ['', '-1'], true) && in_array($params['rid'], ['', '0'], true)) {
            return [
                'status' => 'unsupported',
                'flags' => [],
                'writable' => false,
                'message' => $this->t(gettext(
                    'No rule: the packet was handled by pf itself (e.g. invalid fragment or state mismatch).'
                )),
            ];
        }
        /* rules inside an anchor without rule id (e.g. miniupnpd) are resolved via pf itself */
        $filter = in_array($params['action'], ['pass', 'block'], true)
            && !($params['anchorname'] !== '' && in_array($params['rid'], ['', '0'], true));
        $result = $filter
            ? $this->resolveFilter($params)
            : $this->resolveTranslation($params);

        $result['flags'] = array_values(array_unique($result['flags'] ?? []));
        /*
         * Only an unambiguous, validated, current match of an editable (MVC) rule may be changed (FR-08, AC-12).
         * "config_changed_since_reload" does not block: identity is established against the current
         * configuration by exact text, it only means changes are pending (e.g. right after saving).
         */
        $blocking = ['log_predates_reload', 'last_load_failed', 'alignment_inconsistent', 'pair_mismatch',
            'packet_mismatch',
            'rule_removed', 'rule_not_loaded', 'no_privilege', 'dynamic', 'auto_generated'];
        $origin = $result['origin'] ?? '';
        $result['writable'] = ($result['status'] ?? '') === 'matched'
            && isset(self::SOURCES[$origin])
            && !empty($result['rule']['uuid'])
            && count(array_intersect($blocking, $result['flags'])) === 0
            && !(new ACL())->hasPrivilege($this->getUserName(), 'user-config-readonly')
            && $this->canAccess(self::SOURCES[$origin]['api'] . '/toggle_rule_log');
        if ($result['writable']) {
            $result['actions'] = [
                'set_log' => '/api/liverulenav/resolve/set_log',
                'apply' => self::SOURCES[$origin]['api'] . '/apply',
            ];
        }
        return $result;
    }

    /**
     * translated texts of the dialog (GET), loaded once per live log page
     * @return array
     */
    public function stringsAction()
    {
        $texts = [
            'associated_rule' => gettext('Associated Rule'),
            'loading' => gettext('Resolving rule...'),
            'unavailable' => gettext('Rule information is not available.'),
            'status_matched' => gettext('Matched'),
            'status_probable' => gettext('Probable'),
            'status_ambiguous' => gettext('Not unique'),
            'status_not_found' => gettext('Not found'),
            'status_dynamic' => gettext('Dynamic'),
            'status_unsupported' => gettext('Not supported'),
            'status_error' => gettext('Error'),
            'rule_type' => gettext('Rule type'),
            'rule_id' => gettext('Rule ID'),
            'pf_rule' => gettext('PF rule'),
            'pf_rule_number' => gettext('PF rule number'),
            'generated_line' => gettext('Generated rule'),
            'enabled' => gettext('Enabled'),
            'disabled' => gettext('Disabled'),
            'rule_state' => gettext('Rule'),
            'logging' => gettext('Logging'),
            'no_description' => gettext('(no description)'),
            'candidates' => gettext('Possible rules'),
            'checks' => gettext('Validation against log entry'),
            'open_rule' => gettext('Open Rule'),
            'open_rule_list' => gettext('Open Rule List'),
            'refresh' => gettext('Refresh rule information'),
            'flag_log_predates_reload' => gettext('Log entry is older than the last ruleset reload, may be outdated'),
            'flag_last_load_failed' => gettext('Last ruleset load failed, active rules may differ'),
            'flag_config_changed_since_reload' => gettext('Configuration changed since last apply'),
            'flag_alignment_inconsistent' => gettext('Active ruleset does not match generated ruleset'),
            'flag_historical' => gettext('Resolved against the ruleset active at the time of the log entry'),
            'resolved_against' => gettext('Ruleset loaded at'),
            'flag_pair_mismatch' => gettext('Active rule does not match its generated rule'),
            'flag_packet_mismatch' => gettext('Rule does not match the logged packet'),
            'flag_rule_not_loaded' => gettext('Rule number not present in active ruleset'),
            'flag_rule_removed' => gettext('Rule no longer exists'),
            'flag_auto_generated' => gettext('Automatically generated'),
            'flag_dynamic' => gettext('Dynamically created'),
            'flag_no_privilege' => gettext('No privilege to view this rule'),
            'read_only' => gettext('Read-only: rule is not unambiguously identified or not editable'),
            'enable_logging' => gettext('Enable Logging'),
            'disable_logging' => gettext('Disable Logging'),
            'confirm_title' => gettext('Change logging'),
            'confirm_enable' => gettext('Enable logging for rule \'%s\'? The change is saved and needs to be applied.'),
            'confirm_disable' => gettext(
                'Disable logging for rule \'%s\'? The change is saved and needs to be applied.'
            ),
            'yes' => gettext('Yes'),
            'cancel' => gettext('Cancel'),
            'apply' => gettext('Apply'),
            'saved_not_applied' => gettext('Saved, not yet applied to the active firewall ruleset.'),
            'applied' => gettext('Applied to the active firewall ruleset.'),
            'apply_failed' => gettext('Applying the firewall configuration failed.'),
            'change_failed' => gettext('Change failed, nothing was changed.'),
            'open_configuration' => gettext('Open Configuration'),
            'configured_in' => gettext('Generated by'),
            'derived_note' => gettext(
                'Generated on behalf of this rule (e.g. NAT reflection), change the rule itself.'
            ),
            'expires' => gettext('Expires'),
            'permanent' => gettext('Permanent'),
            'expires_unknown' => gettext('Unknown (no lease found)'),
            'hostname' => gettext('Hostname'),
        ];
        return array_map(fn($text) => $this->t($text), $texts);
    }

    /**
     * resolve a log entry, see class description
     * @return array
     */
    public function lookupAction()
    {
        if (!$this->request->isGet()) {
            return ['status' => 'error', 'message' => $this->t(gettext('Invalid request method'))];
        }
        $params = $this->readParameters();
        if ($params === null) {
            return ['status' => 'error', 'flags' => [], 'message' => $this->t(gettext('Invalid parameters'))];
        }
        return $this->resolve($params);
    }

    /**
     * enable or disable logging of the rule a log entry resolves to.
     * POST: all lookup parameters plus "uuid" (rule shown to the user) and "log" (0|1)
     * @return array
     * @throws UserException when the user is not allowed to change the configuration
     */
    public function setLogAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => $this->t(gettext('Invalid request method'))];
        }
        $this->throwReadOnly();
        $params = $this->readParameters(true);
        $uuid = $this->request->getPost('uuid');
        $log = $this->request->getPost('log');
        if (
            $params === null || !is_string($uuid) || !Type::isUUID($uuid) ||
            !in_array((string)$log, ['0', '1'], true)
        ) {
            return ['status' => 'error', 'message' => $this->t(gettext('Invalid parameters'))];
        }

        $resolved = $this->resolve($params);
        if (empty($resolved['writable']) || ($resolved['rule']['uuid'] ?? null) !== $uuid) {
            return [
                'status' => 'refused',
                'message' => $this->t(gettext(
                    'The rule can no longer be identified unambiguously, nothing was changed.'
                )),
            ];
        }
        $spec = self::SOURCES[$resolved['origin']];

        Config::getInstance()->lock();
        $mdl = new $spec['model']();
        $node = $mdl->getNodeByReference($spec['ref'] . '.' . $uuid);
        $logField = $mdl->getNodeByReference($spec['ref'] . '.' . $uuid . '.log');
        if ($node === null || $logField === null) {
            Config::getInstance()->unlock();
            return ['status' => 'error', 'message' => $this->t(gettext('Rule not found'))];
        }
        $logField->setValue((string)$log);
        /* same audit trail an edit in the rule dialog leaves behind (NFR-06) */
        foreach ($node->iterateItems() as $field) {
            if ($field instanceof JsonAuditField && !$field->getInternalIsVolatile()) {
                $username = $this->getUserName() .
                    (!empty($_SERVER['REMOTE_ADDR']) ? '@' . $_SERVER['REMOTE_ADDR'] : '');
                $field->update($username, 'Live Rule Navigator: logging changed');
            }
        }
        try {
            $mdl->serializeToConfig();
        } catch (\Exception $e) {
            Config::getInstance()->unlock();
            return ['status' => 'error', 'message' => $this->t(gettext('Validation failed, nothing was changed.'))];
        }
        Config::getInstance()->save(['description' => sprintf(
            $log === '1' ? 'Live Rule Navigator: enabled logging of %s rule %s'
                : 'Live Rule Navigator: disabled logging of %s rule %s',
            $this->typeLabel($resolved['origin'], false),
            $uuid
        )]);

        return [
            'status' => 'ok',
            'log' => $log === '1',
            'applied' => false,
            'apply' => $spec['api'] . '/apply',
        ];
    }
}
