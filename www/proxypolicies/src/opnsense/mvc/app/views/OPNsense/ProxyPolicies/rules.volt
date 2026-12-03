{# Proxy Policies: Rules, Exceptions, Policy tester #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<script>
    Object.assign(window.SACL_T, {
        moveUp: '{{ lang._('Move up (checked earlier)')|escape_js }}',
        moveDown: '{{ lang._('Move down (checked later)')|escape_js }}'
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;
        const RULES = '{{ formGridRule["table_id"] }}';

        function setSequence(uuid, seq) {
            const df = $.Deferred();
            ajaxCall(S.API + 'settings/set_rule/' + uuid, {rule: {sequence: String(seq)}}, function (res) {
                if (res && res.result === 'saved') {
                    df.resolve();
                } else {
                    S.showApplyResult({status: 'failed', message: (res && res.validations)
                        ? $.map(res.validations, function (v) { return v; }).join('\n') : JSON.stringify(res)});
                    df.reject();
                }
            });
            return df.promise();
        }

        /* swap the sequence of a rule with its neighbour (dir -1 = up, +1 = down) */
        function moveRule(uuid, dir) {
            ajaxGet(S.API + 'settings/search_rule', {rowCount: -1}, function (data) {
                const rows = ((data && data.rows) || []).slice().sort(function (a, b) {
                    return Number(a.sequence) - Number(b.sequence);
                });
                const i = rows.findIndex(function (r) { return r.uuid === uuid; });
                const j = i + dir;
                if (i < 0 || j < 0 || j >= rows.length) {
                    return;
                }
                let mine = Number(rows[j].sequence), other = Number(rows[i].sequence);
                if (mine === other) {
                    // same sequence: make them differ in the wanted order
                    if (dir < 0) {
                        mine = Math.max(1, other - 1);
                        other = mine === other ? other + 1 : other;
                    } else {
                        mine = other + 1;
                    }
                }
                setSequence(uuid, mine).then(function () {
                    return other !== Number(rows[j].sequence) ? setSequence(rows[j].uuid, other) : $.Deferred().resolve();
                }).always(function () {
                    S.reloadGrid(RULES);
                    $(document).trigger('settings-changed');
                });
            });
        }

        S.grid(RULES, 'rule', {
            commands: {
                move_up: {
                    classname: 'fa fa-fw fa-arrow-up', title: T.moveUp, sequence: 50,
                    method: function (event, cell) {
                        moveRule(cell.getData().uuid, -1);
                    }
                },
                move_down: {
                    classname: 'fa fa-fw fa-arrow-down', title: T.moveDown, sequence: 60,
                    method: function (event, cell) {
                        moveRule(cell.getData().uuid, 1);
                    }
                }
            }
        });
        S.grid('{{ formGridBypass["table_id"] }}', 'bypass');

        /* policy tester */
        function runTest() {
            $('#test_result').html('<i class="fa fa-spinner fa-pulse"></i>');
            ajaxCall(S.API + 'service/test', {
                client: $('#test_client').val(), url: $('#test_url').val(), mode: $('#test_mode').val(),
                user: $('#test_user').val()
            }, function (data) {
                if (!data || data.status !== 'ok') {
                    $('#test_result').html('<div class="alert alert-warning">' + S.esc((data && data.message) || '?') + '</div>');
                    return;
                }
                let html = '<p>' + S.badge(data.verdict) + ' <code>' + S.esc(data.host) + '</code>'
                    + (data.ref ? ' &mdash; ' + S.esc(data.label) : '') + '</p><ol>';
                $.each(data.steps || [], function (i, st) {
                    html += '<li>' + S.esc(st) + '</li>';
                });
                $('#test_result').html(html + '</ol>');
            });
        }
        $('#test_run').click(runTest);
        $('#test_client, #test_url, #test_user').on('keyup', function (e) {
            if (e.key === 'Enter') {
                runTest();
            }
        });
    });
</script>

<ul class="nav nav-tabs sacl-tabs" data-tabs="tabs">
    <li class="active"><a data-toggle="tab" href="#tab_rules">{{ lang._('Rules') }}</a></li>
    <li><a data-toggle="tab" href="#tab_bypass">{{ lang._('Exceptions') }}</a></li>
    <li><a data-toggle="tab" href="#tab_test">{{ lang._('Policy tester') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="tab_rules" class="tab-pane fade in active">
        <div class="alert alert-info" role="alert" style="margin: 10px;">
            {{ lang._('One rule list for transparent and explicit clients. Rules are checked from the lowest sequence to the highest; the first matching rule wins; if none matches, the default action of the network of the client applies. Exceptions are checked before the rules. The arrows move a rule up or down.') }}
        </div>
        {{ partial('layout_partials/base_bootgrid_table', formGridRule + ['command_width': '160']) }}
    </div>
    <div id="tab_bypass" class="tab-pane fade in">
        <div class="alert alert-info" role="alert" style="margin: 10px;">
            {{ lang._('Destinations handled before every rule. "Via the proxy": always allowed through Squid, never inspected (names only). "Direct": the proxy is not used at all (transparent: not redirected; explicit: DIRECT in the PAC file); tick "Allow direct access" to let the plugin create the firewall rule (and outbound NAT for public destinations).') }}
        </div>
        {{ partial('layout_partials/base_bootgrid_table', formGridBypass) }}
    </div>
    <div id="tab_test" class="tab-pane fade in">
        <div class="sacl-pad">
            <p class="text-muted">{{ lang._('Shows which exception, rule or default action decides for a client and a site, with the saved settings (also before Apply).') }}</p>
            <div class="sacl-bar">
                <input id="test_client" type="text" class="form-control" placeholder="{{ lang._('Client IP, e.g. 192.168.10.10') }}">
                <input id="test_url" type="text" class="form-control" style="min-width: 18em;" placeholder="{{ lang._('URL or name, e.g. https://www.example.com') }}">
                <select id="test_mode" class="form-control">
                    <option value="transparent">{{ lang._('Transparent') }}</option>
                    <option value="explicit">{{ lang._('Explicit') }}</option>
                </select>
                <input id="test_user" type="text" class="form-control" placeholder="{{ lang._('Active Directory user (optional)') }}">
                <button id="test_run" class="btn btn-primary" type="button"><i class="fa fa-play"></i> {{ lang._('Test') }}</button>
            </div>
            <p class="text-muted"><small>{{ lang._('With a user, rules using Active Directory groups are checked against the groups of this user (explicit clients of networks set to Active Directory).') }}</small></p>
            <div id="test_result" style="margin-top: 10px;"></div>
        </div>
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogRule, 'id': formGridRule['edit_dialog_id'], 'label': lang._('Edit rule')]) }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogBypass, 'id': formGridBypass['edit_dialog_id'], 'label': lang._('Edit exception')]) }}
