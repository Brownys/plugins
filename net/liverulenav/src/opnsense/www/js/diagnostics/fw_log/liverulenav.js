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
 * Live Rule Navigator: adds an "Associated Rule" section to the "Detailed rule info" dialog
 * of Firewall: Log Files: Live View.
 *
 * The core dialog is left untouched. It announces itself with the event "firewall_log_details"
 * (record, dialog body), the extension point of the live log; this script is loaded from
 * /ui/js/diagnostics/fw_log/ by the live log page. Older versions without that event are
 * supported by reading the field cells (td/span.act_info_fld_<name>) of a shown dialog.
 * Navigation opens new tabs, so filters and buffered entries of the live view are kept (FR-09).
 * Any failure is contained here and never affects the live log (NFR-07).
 */
(function ($) {
    'use strict';

    /* loaded once, even when both the core extension point and the compatibility hook include it */
    if (window.liveRuleNavLoaded) {
        return;
    }
    window.liveRuleNavLoaded = true;

    const STYLE = [
        '.lrn-section { margin-top: 10px; border-top: 1px solid #ddd; padding-top: 10px; }',
        '.lrn-section h4 { margin: 0 0 6px 0; font-weight: bold; }',
        '.lrn-title { display: flex; justify-content: space-between; align-items: center; font-size: 16px; ' +
            'font-weight: bold; }',
        '.lrn-path { color: #777; margin-bottom: 6px; }',
        '.lrn-flags .label { display: inline-block; margin: 0 4px 4px 0; }',
        '.lrn-pre { white-space: pre-wrap; word-break: break-all; font-size: 11px; margin: 4px 0; padding: 4px 6px; }',
        '.lrn-actions { margin-top: 8px; }',
        '.lrn-actions .btn { margin-right: 4px; }',
        '.lrn-notice { padding: 6px 10px; margin: 6px 0; }',
        '.lrn-section details summary { cursor: pointer; color: #777; }'
    ].join(' ');
    $('<style/>').text(STYLE).appendTo('head');

    const ENDPOINT = '/api/liverulenav/resolve/lookup';
    const STRINGS_ENDPOINT = '/api/liverulenav/resolve/strings';
    const FIELDS = ['action', 'rulenr', 'subrulenr', 'anchorname', 'rid', 'interface', 'ipversion',
        'protoname', 'src', 'dst', 'srcport', 'dstport', '__timestamp__'];
    const STATUS_CLASS = {
        matched: 'label-success',
        probable: 'label-warning',
        ambiguous: 'label-warning',
        not_found: 'label-danger',
        dynamic: 'label-info',
        unsupported: 'label-default',
        error: 'label-default'
    };
    const FLAG_CLASS = {
        historical: 'label-info',
        auto_generated: 'label-info',
        dynamic: 'label-info'
    };

    /* minimal fallback in case the translated texts cannot be loaded */
    const FALLBACK = {
        associated_rule: 'Associated Rule',
        loading: 'Resolving rule...',
        unavailable: 'Rule information is not available.'
    };
    let strings = null;
    let stringsRequest = null;

    /**
     * translated texts (plugin catalog with core fallback, see ResolveController::stringsAction),
     * loaded once per page
     */
    function loadStrings() {
        if (stringsRequest === null) {
            stringsRequest = $.Deferred();
            $.ajax({url: STRINGS_ENDPOINT, type: 'GET', dataType: 'json', timeout: 10000})
                .done(function (data) {
                    strings = decodeEntities(data || {});
                })
                .always(function () {
                    stringsRequest.resolve();
                });
        }
        return stringsRequest.promise();
    }

    function t(key) {
        if (strings && typeof strings[key] === 'string') {
            return strings[key];
        }
        return FALLBACK[key] !== undefined ? FALLBACK[key] : key;
    }

    /**
     * collect the log record from the dialog, values are rendered as text by fw_log.volt,
     * icon fields (action, dir) as " [value]"
     */
    function readRecord($dialog) {
        const record = {};
        $dialog.find('[class*="act_info_fld_"]').each(function () {
            const match = (this.className.match(/act_info_fld_(\S+)/) || [])[1];
            if (!match || record[match] !== undefined) {
                return;
            }
            let value = $(this).text().trim();
            const bracket = value.match(/^\[(.*)\]$/);
            if (bracket) {
                value = bracket[1];
            }
            record[match] = value;
        });
        /* the rid cell holds a link (and an icon) when present */
        const $rid = $dialog.find('td.act_info_fld_rid a');
        if ($rid.length) {
            record.rid = $rid.text().trim();
        }
        return record;
    }

    /**
     * The OPNsense API html-encodes string values (XSS protection). Everything here is rendered
     * via .text(), so decode once to show "<table>" and "->" instead of "&lt;table&gt;" / "-&gt;".
     */
    const decoder = document.createElement('textarea');

    function decodeEntities(value) {
        if (typeof value === 'string') {
            /* values may arrive encoded more than once (e.g. descriptions stored encoded) */
            for (let i = 0; i < 3 && value.indexOf('&') !== -1; i++) {
                decoder.innerHTML = value;
                if (decoder.value === value) {
                    break;
                }
                value = decoder.value;
            }
            return value;
        }
        if (Array.isArray(value)) {
            return value.map(decodeEntities);
        }
        if (value !== null && typeof value === 'object') {
            const result = {};
            Object.keys(value).forEach(function (key) {
                result[key] = decodeEntities(value[key]);
            });
            return result;
        }
        return value;
    }

    function labelRow(label, $value) {
        return $('<tr/>')
            .append($('<td/>').text(label))
            .append($('<td/>').append($value));
    }

    /**
     * confirmation dialog, OPNsense helper when available
     */
    function confirmAction(message, callback) {
        if (typeof stdDialogConfirm === 'function') {
            /* message as text node: rule descriptions are user content and must not render as html */
            stdDialogConfirm(t('confirm_title'), $('<span/>').text(message), t('yes'), t('cancel'),
                callback, 'warning');
        } else if (window.confirm(message)) {
            callback();
        }
    }

    /**
     * POST with the session CSRF token, OPNsense helper (ajaxCall) when available
     */
    function post(url, payload, callback) {
        if (typeof ajaxCall === 'function') {
            ajaxCall(url, payload, function (data) {
                callback(decodeEntities(data || {}));
            });
            return;
        }
        $.ajax({url: url, type: 'POST', contentType: 'application/json', dataType: 'json',
            data: JSON.stringify(payload)})
            .always(function (data) {
                callback(decodeEntities(data && data.status ? data : {}));
            });
    }

    function renderNotice($target, ctx) {
        const state = ctx.state;
        if (state.pendingApply) {
            const $apply = $('<button type="button" class="btn btn-primary btn-xs"/>')
                .append($('<i class="fa fa-fw fa-check"/>'))
                .append(document.createTextNode(' ' + t('apply')));
            $apply.on('click', function () {
                $apply.prop('disabled', true).find('i').attr('class', 'fa fa-fw fa-spinner fa-pulse');
                post(state.pendingApply, {}, function (resp) {
                    const ok = typeof resp.status === 'string' && resp.status.toLowerCase().indexOf('error') === -1;
                    state.pendingApply = ok ? null : state.pendingApply;
                    state.notice = ok ? {type: 'success', text: t('applied')}
                        : {type: 'danger', text: t('apply_failed')};
                    ctx.refresh();
                });
            });
            $target.append($('<div class="alert alert-warning lrn-notice"/>')
                .append($('<span/>').text(t('saved_not_applied') + ' '))
                .append($apply));
        } else if (state.notice) {
            $target.append($('<div class="alert lrn-notice"/>')
                .addClass('alert-' + state.notice.type)
                .text(state.notice.text));
        }
    }

    function loggingButton(data, title, ctx) {
        const rule = data.rule;
        const enable = !rule.log;
        const $btn = $('<button type="button" class="btn btn-default btn-sm"/>')
            .append($('<i class="fa fa-fw"/>').addClass(enable ? 'fa-bell' : 'fa-bell-slash'))
            .append(document.createTextNode(' ' + t(enable ? 'enable_logging' : 'disable_logging')));
        if (!data.writable || !data.actions) {
            /* visible but inactive: explains why no change is offered (FR-08) */
            return $btn.prop('disabled', true).attr('title', t('read_only'));
        }
        $btn.on('click', function () {
            const question = t(enable ? 'confirm_enable' : 'confirm_disable').replace('%s', title);
            confirmAction(question, function () {
                $btn.prop('disabled', true);
                const payload = $.extend({}, ctx.params, {uuid: rule.uuid, log: enable ? '1' : '0'});
                post(data.actions.set_log, payload, function (resp) {
                    if (resp.status === 'ok') {
                        ctx.state.pendingApply = resp.apply || data.actions.apply;
                        ctx.state.notice = null;
                    } else {
                        ctx.state.notice = {type: 'danger', text: resp.message || t('change_failed')};
                    }
                    ctx.refresh();
                });
            });
        });
        return $btn;
    }

    /**
     * best effort: append the host name of an address (UPnP internal client), core diagnostics api
     */
    function reverseLookup(address, $value) {
        if (!address) {
            return;
        }
        $.ajax({url: '/api/diagnostics/dns/reverse_lookup', type: 'GET', data: {address: address},
            dataType: 'json', timeout: 5000})
            .done(function (resp) {
                const name = decodeEntities((resp || {})[address]);
                if (typeof name === 'string' && name !== '' && name !== address) {
                    $value.text(address + ' (' + name + ')');
                }
            });
    }

    function render($target, data, ctx) {
        const refresh = ctx.refresh;
        $target.empty();
        $target.append($('<h4/>').text(t('associated_rule')));

        const status = data.status || 'error';
        const rule = data.rule || null;
        const $badge = $('<span class="label"/>')
            .addClass(STATUS_CLASS[status] || 'label-default')
            .text(t('status_' + status));

        let title = rule
            ? ((rule.description || '').trim() || t('no_description'))
            : (data.generated && data.generated.descr) || '';
        if (!title && data.message) {
            title = data.message;
        }
        $target.append($('<div class="lrn-title"/>').append($('<span/>').text(title)).append($badge));
        if (data.rule_type) {
            $target.append($('<div class="lrn-path"/>').text(data.rule_type));
        }
        renderNotice($target, ctx);

        if (data.flags && data.flags.length) {
            const $flags = $('<div class="lrn-flags"/>');
            data.flags.forEach(function (flag) {
                $flags.append($('<span class="label"/>')
                    .addClass(FLAG_CLASS[flag] || 'label-warning')
                    .text(t('flag_' + flag)));
            });
            $target.append($flags);
        }
        if (data.snapshot && data.snapshot.loaded_at) {
            $target.append($('<div class="lrn-path"/>').text(
                t('resolved_against') + ' ' + new Date(data.snapshot.loaded_at * 1000).toLocaleString()));
        }

        const links = data.links || {};
        const $tbody = $('<tbody/>');
        if (data.parent_label) {
            $tbody.append(labelRow(t('configured_in'), $('<span/>').text(data.parent_label)));
        }
        if (data.derived) {
            $tbody.append(labelRow(t('configured_in'), $('<span/>').text(t('derived_note'))));
        }
        if (rule) {
            (rule.fields || []).forEach(function (field) {
                const $value = $('<span/>').text(field.value);
                $tbody.append(labelRow(field.label, $value));
                if (field.key === 'internal_ip') {
                    reverseLookup(field.value, $value);
                }
            });
            if (rule.expires !== undefined) {
                let expires = t('expires_unknown');
                if (rule.expires === 0) {
                    expires = t('permanent');
                } else if (rule.expires) {
                    expires = new Date(rule.expires * 1000).toLocaleString();
                }
                $tbody.append(labelRow(t('expires'), $('<span/>').text(expires)));
            }
            if (rule.uuid) {
                $tbody.append(labelRow(t('rule_state'),
                    $('<span/>').text(rule.enabled ? t('enabled') : t('disabled'))));
            }
            if (rule.log !== null && rule.log !== undefined) {
                $tbody.append(labelRow(t('logging'), $('<span/>').text(rule.log ? t('enabled') : t('disabled'))));
            }
            if (rule.uuid) {
                $tbody.append(labelRow(t('rule_id'), $('<code/>').text(rule.uuid)));
            }
        }
        if (data.pf && data.pf.nr !== null && data.pf.nr !== undefined) {
            $tbody.append(labelRow(t('pf_rule_number'),
                $('<span/>').text((data.pf.anchor ? data.pf.anchor + ' ' : '') + data.pf.nr)));
        }
        if (data.pf && data.pf.text) {
            const anchor = data.pf.anchor ? data.pf.anchor + ' ' : '';
            $tbody.append(labelRow(t('pf_rule'),
                $('<pre class="lrn-pre"/>').text(anchor + '@' + data.pf.nr + ' ' + data.pf.text)));
        }
        if (data.generated && data.generated.line) {
            $tbody.append(labelRow(t('generated_line'), $('<pre class="lrn-pre"/>').text(data.generated.line)));
        }
        if ($tbody.children().length) {
            $target.append($('<table class="table table-condensed"/>').append($tbody));
        }

        if (data.candidates && data.candidates.length && status !== 'matched') {
            const $list = $('<ul/>');
            data.candidates.forEach(function (cand) {
                $list.append($('<li/>').text((cand.rule_type || '') + ': ' + (cand.descr || cand.uuid || '')));
            });
            $target.append($('<div/>').append($('<strong/>').text(t('candidates'))).append($list));
        }

        if (data.checks && data.checks.length) {
            const $checks = $('<ul/>');
            data.checks.forEach(function (check) {
                const icon = check.result === 'ok' ? 'fa-check text-success'
                    : check.result === 'fail' ? 'fa-times text-danger' : 'fa-question text-muted';
                $checks.append($('<li/>')
                    .append($('<i class="fa fa-fw"/>').addClass(icon))
                    .append($('<span/>').text(
                        ' ' + check.name + ': ' + check.expected + ' / ' + (check.actual || '-')
                    )));
            });
            $target.append($('<details/>').append($('<summary/>').text(t('checks'))).append($checks));
        }

        const $actions = $('<div class="lrn-actions"/>');
        if (links.parent) {
            $actions.append($('<a class="btn btn-default btn-sm" target="_blank" rel="noopener"/>')
                .attr('href', links.parent)
                .attr('title', data.parent_label || '')
                .append($('<i class="fa fa-fw fa-cogs"/>'))
                .append(document.createTextNode(' ' + t('open_configuration'))));
        }
        if (links.rule) {
            $actions.append($('<a class="btn btn-default btn-sm" target="_blank" rel="noopener"/>')
                .attr('href', links.rule)
                .append($('<i class="fa fa-fw fa-external-link"/>'))
                .append(document.createTextNode(' ' + t('open_rule'))));
        }
        if (links.list) {
            $actions.append($('<a class="btn btn-default btn-sm" target="_blank" rel="noopener"/>')
                .attr('href', links.list)
                .append($('<i class="fa fa-fw fa-list"/>'))
                .append(document.createTextNode(' ' + t('open_rule_list'))));
        }
        if (rule && rule.uuid) {
            $actions.append(loggingButton(data, title, ctx));
        }
        $actions.append($('<button type="button" class="btn btn-default btn-sm"/>')
            .attr('title', t('refresh'))
            .append($('<i class="fa fa-fw fa-refresh"/>'))
            .on('click', refresh));
        $target.append($actions);
    }

    function resolve($target, record, state) {
        const params = {};
        FIELDS.forEach(function (name) {
            params[name] = record[name] !== undefined ? record[name] : '';
        });
        /* state survives refreshes of this dialog: pending apply, last notice */
        state = state || {pendingApply: null, notice: null};
        const refresh = function () {
            resolve($target, record, state);
        };
        const ctx = {params: params, state: state, refresh: refresh};
        $target.empty()
            .append($('<h4/>').text(t('associated_rule')))
            .append($('<span/>').append($('<i class="fa fa-spinner fa-pulse"/>')).append(' ' + t('loading')));
        $.ajax({url: ENDPOINT, type: 'GET', data: params, dataType: 'json', timeout: 30000})
            .done(function (data) {
                try {
                    render($target, decodeEntities(data || {}), ctx);
                } catch (e) {
                    render($target, {status: 'error', message: t('unavailable')}, ctx);
                }
            })
            .fail(function () {
                /* e.g. missing privilege (403) or plugin backend unavailable */
                render($target, {status: 'error', message: t('unavailable')}, ctx);
            });
    }

    const ACTIONS = ['pass', 'block', 'nat', 'rdr', 'binat'];

    function attach($body, record) {
        if ($body.find('.lrn-section').length || ACTIONS.indexOf(record.action) === -1) {
            return;
        }
        const $section = $('<div class="lrn-section"/>');
        $body.append($section);
        loadStrings().then(function () {
            resolve($section, record);
        });
    }

    /* extension point of the live log (core): the log record is passed as data */
    $(document).on('firewall_log_details', function (event, record, $body) {
        try {
            const values = {};
            FIELDS.forEach(function (name) {
                const value = record && record[name] !== undefined && record[name] !== null ? record[name] : '';
                values[name] = String(value).trim();
            });
            attach($($body), values);
        } catch (e) {
            /* never interfere with the live log */
            if (window.console) {
                console.warn('liverulenav:', e);
            }
        }
    });

    /* versions without the extension point: read the field cells of the shown dialog */
    $(document).on('shown.bs.modal', '.modal', function () {
        const $dialog = $(this);
        /* let the extension point event (fired from the same "shown" handler chain) go first */
        setTimeout(function () {
            try {
                if (!$dialog.find('.act_info_fld_rulenr').length) {
                    return;
                }
                attach($dialog.find('.bootstrap-dialog-message').first(), readRecord($dialog));
            } catch (e) {
                if (window.console) {
                    console.warn('liverulenav:', e);
                }
            }
        }, 0);
    });
})(jQuery);
