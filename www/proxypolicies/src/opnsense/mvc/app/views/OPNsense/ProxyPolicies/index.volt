{# Proxy Policies: Dashboard #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<script>
    Object.assign(window.SACL_T, {
        mode: '{{ lang._('Proxy mode')|escape_js }}',
        defaultAction: '{{ lang._('Default action')|escape_js }}',
        ad: '{{ lang._('Active Directory')|escape_js }}',
        explicitAt: '{{ lang._('Explicit proxy')|escape_js }}',
        wpad: '{{ lang._('WPAD')|escape_js }}',
        disabled: '{{ lang._('disabled')|escape_js }}',
        noIp: '{{ lang._('no static IPv4 address')|escape_js }}',
        ifAddress: '{{ lang._('Address of the interface')|escape_js }}',
        stOk: '{{ lang._('Working')|escape_js }}',
        stWarning: '{{ lang._('Working, check the warnings')|escape_js }}',
        stError: '{{ lang._('Not working: see the prerequisites')|escape_js }}',
        stOff: '{{ lang._('Disabled')|escape_js }}',
        fixHere: '{{ lang._('Fix it')|escape_js }}',
        tlsPlugin: '{{ lang._('Transparent HTTPS: filtered per network by this plugin (SSL inspection off).')|escape_js }}',
        tlsOsquid: '{{ lang._('Transparent HTTPS: handled by os-squid (SSL inspection on), one list shared by all networks.')|escape_js }}',
        tlsNone: '{{ lang._('Transparent HTTPS: not redirected (no CA selected).')|escape_js }}',
        since: '{{ lang._('Since')|escape_js }}',
        modeNames: {
            transparent: '{{ lang._('Transparent only')|escape_js }}',
            explicit: '{{ lang._('Explicit only')|escape_js }}',
            both: '{{ lang._('Transparent and explicit')|escape_js }}'
        },
        actionNames: {
            allow: '{{ lang._('Allow')|escape_js }}',
            deny: '{{ lang._('Deny')|escape_js }}',
            learn: '{{ lang._('Allow and log (learning mode)')|escape_js }}'
        }
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;

        /* the check message names this interface (opt1 must not match opt10) */
        function mentions(msg, ifname) {
            return !!ifname && new RegExp('(^|[^\\w])' + ifname.replace(/[^\w]/g, '') + '([^\\w]|$)').test(String(msg));
        }

        function networkLevel(n, checks) {
            if (!n.configured) {
                return 'off';
            }
            if (!n.enabled) {
                return 'error';
            }
            let level = 'ok';
            $.each(checks, function (i, c) {
                if (c.level === 'ok') {
                    return;
                }
                const mine = c.network !== undefined
                    ? (c.network === n.uuid || c.network === n.interface)
                    : mentions(c.message, n.interface);
                const global = c.network === undefined && !c._local;
                if (mine || global) {
                    if (c.level === 'error') {
                        level = 'error';
                    } else if (level === 'ok') {
                        level = 'warning';
                    }
                }
            });
            return level;
        }

        function renderCards(status, rows) {
            const byIf = {};
            $.each(rows, function (i, r) {
                byIf[r.interface] = r;
            });
            const checks = status.checks || [];
            // a check naming one interface is local to that network, the others concern every network
            $.each(checks, function (i, c) {
                $.each(status.networks || [], function (j, n) {
                    if (mentions(c.message, n.interface)) {
                        c._local = true;
                    }
                });
            });
            let html = '';
            $.each(status.networks || [], function (i, n) {
                const r = byIf[n.interface] || {};
                const net = {
                    uuid: n.uuid || r.uuid, interface: n.interface,
                    configured: r.enabled !== undefined ? r.enabled === '1' : true,
                    enabled: n.enabled
                };
                const level = networkLevel(net, checks);
                const label = {ok: T.stOk, warning: T.stWarning, error: T.stError, off: T.stOff}[level];
                const mode = T.modeNames[r.mode] || n.mode;
                const def = T.actionNames[n.default_action || r.default_action] || n['default'];
                const explicit = r.mode === 'transparent' ? '-'
                    : (n.explicit ? '<code>' + S.esc(n.explicit) + '</code>' : S.esc(T.ifAddress));
                const ad = (n.auth !== undefined ? n.auth : r.auth === 'kerberos') ? '<i class="fa fa-check text-success"></i> '
                    + S.esc(T.yes) : S.esc(T.none);
                const wpad = (r.wpad === '1' || n.wpad === true) ? S.esc(T.yes) : S.esc(T.none);
                html += '<div class="col-xs-12 col-sm-6 col-lg-4"><div class="sacl-card' + (level === 'off' ? ' text-muted' : '') + '">'
                    + '<h4><span class="sacl-dot sacl-dot-' + level + '" title="' + S.esc(label) + '"></span>'
                    + '<a href="/ui/proxypolicies/index/networks">' + S.esc(n.label) + '</a></h4>'
                    + '<p class="sacl-muted"><small>' + S.esc(r['%interface'] || n.interface) + ' &middot; '
                    + S.esc(n.cidr && n.cidr !== '-' ? n.cidr : T.noIp) + ' &middot; ' + S.esc(label) + '</small></p><dl>'
                    + '<dt>' + S.esc(T.mode) + '</dt><dd>' + S.esc(mode) + '</dd>'
                    + '<dt>' + S.esc(T.defaultAction) + '</dt><dd>' + S.badge(n.default_action || r.default_action || '', def) + '</dd>'
                    + '<dt>' + S.esc(T.explicitAt) + '</dt><dd>' + explicit + '</dd>'
                    + '<dt>' + S.esc(T.ad) + '</dt><dd>' + ad + '</dd>'
                    + '<dt>' + S.esc(T.wpad) + '</dt><dd>' + wpad + '</dd>'
                    + '</dl></div></div>';
            });
            $('#sacl_cards').html(html);
            $('#sacl_wizard_cta').toggle(!(status.networks || []).length);
        }

        function renderChecks(status) {
            let html = '';
            $.each(status.checks || [], function (i, c) {
                const link = S.checkLink(c);
                html += '<div class="sacl-check"><i class="fa ' + S.checkIcon(c.level) + '"></i> ' + S.esc(c.message)
                    + (c.level !== 'ok' && link ? ' <a class="btn btn-default btn-xs" href="' + S.esc(link) + '"><i class="fa fa-wrench"></i> '
                        + S.esc(T.fixHere) + '</a>' : '') + '</div>';
            });
            $.each(status.warnings || [], function (i, w) {
                html += '<div class="sacl-check"><i class="fa fa-exclamation-triangle text-warning"></i> ' + S.esc(w) + '</div>';
            });
            $('#sacl_checks').html(html);
            $('#sacl_tls').text(status.tls === 'plugin' ? T.tlsPlugin : (status.tls === 'os-squid' ? T.tlsOsquid : T.tlsNone));
            $.each(status.counts || {}, function (k, v) {
                $('#sacl_count_' + k).text(v.enabled + ' / ' + v.total);
            });
        }

        S.status().done(function (status) {
            renderChecks(status);
            ajaxGet(S.API + 'settings/search_network', {rowCount: -1}, function (data) {
                renderCards(status, (data && data.rows) || []);
            });
        });

        ajaxGet(S.API + 'service/stats', {}, function (data) {
            if (!data || !data.totals) {
                return;
            }
            $('#sacl_n_allow').text(data.totals.allow);
            $('#sacl_n_deny').text(data.totals.deny);
            $('#sacl_n_learn').text(data.totals.learn);
            $('#sacl_stats_since').text(data.since ? T.since + ' ' + data.since : T.noEntries);
            let top = '';
            $.each(data.top_denied || [], function (i, r) {
                top += '<tr><td>' + S.esc(r.host) + ' <button class="btn btn-default btn-xs sacl-add" data-host="' + S.esc(r.host)
                    + '" title="' + S.esc(T.addTitle) + '"><i class="fa fa-plus"></i></button></td><td class="text-right">'
                    + S.esc(r.count) + '</td></tr>';
            });
            $('#sacl_top_denied tbody').html(top || S.emptyRow(2));
            let rules = '';
            $.each(data.rules || [], function (i, r) {
                rules += '<tr' + (r.enabled ? '' : ' class="text-muted"') + '><td>' + S.esc(r.label) + '</td><td class="text-right">'
                    + S.esc(r.hits) + '</td></tr>';
            });
            $('#sacl_rule_hits tbody').html(rules || S.emptyRow(2));
        });
        ajaxGet(S.API + 'log/active', {}, function (data) {
            $('#sacl_n_active').text(data && data.rows ? data.rows.length : '-');
        });
        ajaxGet(S.API + 'temp/search', {}, function (data) {
            const rows = (data && data.rows) || [];
            $('#sacl_n_temp').text(data && data.rows ? rows.filter(function (r) {
                return r.remaining === undefined || Number(r.remaining) > 0;
            }).length : '-');
        });
        $(document).on('click', '.sacl-add', function () {
            S.addToList([$(this).data('host')]);
        });
    });
</script>

<div class="content-box">
    <div class="sacl-pad">
        <div id="sacl_wizard_cta" class="jumbotron text-center" style="display: none; padding: 20px;">
            <h3>{{ lang._('No network uses the proxy yet') }}</h3>
            <p>{{ lang._('The setup wizard creates a network, its policy and its rules in a few steps.') }}</p>
            <a class="btn btn-primary btn-lg" href="/ui/proxypolicies/index/wizard"><i class="fa fa-magic"></i> {{ lang._('Start the setup wizard') }}</a>
        </div>

        <h3>{{ lang._('Networks') }}</h3>
        <div class="row" id="sacl_cards"></div>

        <h3>{{ lang._('Today') }}</h3>
        <div class="row">
            <div class="col-xs-6 col-sm-4 col-md-2 sacl-tile"><div class="sacl-num text-success" id="sacl_n_allow">-</div>{{ lang._('allowed') }}</div>
            <div class="col-xs-6 col-sm-4 col-md-2 sacl-tile"><div class="sacl-num text-danger" id="sacl_n_deny">-</div>{{ lang._('refused') }}</div>
            <div class="col-xs-6 col-sm-4 col-md-2 sacl-tile"><div class="sacl-num text-info" id="sacl_n_learn">-</div>{{ lang._('learning') }}</div>
            <div class="col-xs-6 col-sm-4 col-md-2 sacl-tile"><a href="/ui/proxypolicies/index/log#log_active"><div class="sacl-num" id="sacl_n_active">-</div>{{ lang._('Open connections') }}</a></div>
            <div class="col-xs-6 col-sm-4 col-md-2 sacl-tile"><a href="/ui/proxypolicies/index/temporary"><div class="sacl-num" id="sacl_n_temp">-</div>{{ lang._('Temporary access') }}</a></div>
            <div class="col-xs-6 col-sm-4 col-md-2 sacl-tile"><a href="/ui/proxypolicies/index/reports"><div class="sacl-num"><i class="fa fa-bar-chart"></i></div>{{ lang._('Reports') }}</a></div>
        </div>
        <p class="text-muted"><small id="sacl_stats_since"></small></p>

        <h3>{{ lang._('Prerequisites') }}</h3>
        <div id="sacl_checks"></div>
        <p class="text-muted" id="sacl_tls"></p>

        <div class="row">
            <div class="col-md-4">
                <h4>{{ lang._('Objects') }}</h4>
                <table class="table table-condensed">
                    <tbody>
                    <tr><td><a href="/ui/proxypolicies/index/rules">{{ lang._('Rules') }}</a></td><td class="text-right" id="sacl_count_rules"></td></tr>
                    <tr><td><a href="/ui/proxypolicies/index/rules#tab_bypass">{{ lang._('Exceptions') }}</a></td><td class="text-right" id="sacl_count_bypasses"></td></tr>
                    <tr><td><a href="/ui/proxypolicies/index/objects#obj_clients">{{ lang._('Client groups') }}</a></td><td class="text-right" id="sacl_count_clients"></td></tr>
                    <tr><td><a href="/ui/proxypolicies/index/objects#obj_domainlists">{{ lang._('Domain lists') }}</a></td><td class="text-right" id="sacl_count_domainlists"></td></tr>
                    </tbody>
                </table>
                <p class="text-muted"><small>{{ lang._('Enabled / total.') }}</small></p>
            </div>
            <div class="col-md-4 sacl-table">
                <h4>{{ lang._('Most refused names') }}</h4>
                <table id="sacl_top_denied" class="table table-condensed"><tbody></tbody></table>
            </div>
            <div class="col-md-4 sacl-table">
                <h4>{{ lang._('Hits per rule') }}</h4>
                <table id="sacl_rule_hits" class="table table-condensed"><tbody></tbody></table>
                <p class="text-muted"><small>{{ lang._('A rule with 0 hits over a long period may be useless.') }}</small></p>
            </div>
        </div>
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
