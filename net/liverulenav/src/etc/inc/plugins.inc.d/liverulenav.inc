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
 * Live Rule Navigator: record which configuration rule every translation rule number belongs to,
 * each time a new ruleset becomes active, so older log entries resolve against the ruleset that
 * was active when they were written (requirement 6.5).
 *
 * OPNsense 26.7 offers no "ruleset loaded" hook. filter_configure_sync() runs the
 * "rules_source_nat" hook only after pfctl loaded the new ruleset successfully, which makes it a
 * reliable signal. This plugin contributes no rules there (returns an empty list) and only
 * queues the snapshot in the background, so the firewall reload is not delayed.
 */

function liverulenav_run()
{
    return [
        'rules_source_nat' => 'liverulenav_ruleset_loaded',
    ];
}

function liverulenav_ruleset_loaded()
{
    /*
     * Synchronous, cheap marker of this load (keyed like the snapshot by the mtime of the loaded
     * rules.debug). A load without snapshot (e.g. configd not running yet during boot) is then
     * recognized as an unknown period instead of being attributed to the previous ruleset.
     */
    $loaded_at = @filemtime('/tmp/rules.debug');
    if ($loaded_at) {
        @mkdir('/var/db/liverulenav/snapshots', 0700, true);
        @file_put_contents('/var/db/liverulenav/snapshots/loads', $loaded_at . "\n", FILE_APPEND | LOCK_EX);
    }
    try {
        configd_run('liverulenav snapshot', true);
    } catch (\Throwable $e) {
        /* never interfere with the firewall reload */
        error_log('liverulenav: snapshot not queued: ' . $e->getMessage());
    }
    return [];
}
