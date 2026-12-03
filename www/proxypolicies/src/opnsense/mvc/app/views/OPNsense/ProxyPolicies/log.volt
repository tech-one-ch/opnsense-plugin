{# Proxy Policies: Log (live requests, open connections, learning mode) #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<script>
    Object.assign(window.SACL_T, {
        allowHour: '{{ lang._('Allow 1 h')|escape_js }}',
        allowHourTitle: '{{ lang._('Temporary access for 1 hour to this name (no Apply needed)')|escape_js }}',
        noActive: '{{ lang._('No open connection.')|escape_js }}',
        activeError: '{{ lang._('The open connections cannot be read (Squid stopped, or Apply not done yet).')|escape_js }}'
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;
        let offset = 0, rows = [], timer = null, tailOk = true;

        function filters() {
            return {
                q: $('#log_q').val(), client: $('#log_client').val(), verdict: $('#log_verdict').val(),
                user: $('#log_user').val(), limit: $('#log_limit').val()
            };
        }

        function render() {
            let html = '';
            $.each(rows, function (i, e) {
                let btn = '';
                if ((e.verdict === 'deny' || e.verdict === 'learn') && e.host) {
                    btn += ' <button type="button" class="btn btn-default btn-xs sacl-add" data-host="' + S.esc(e.host) + '" title="'
                        + S.esc(T.addTitle) + '"><i class="fa fa-plus"></i></button>';
                }
                if (e.verdict === 'deny' && e.host && (e.user || e.client)) {
                    btn += ' <button type="button" class="btn btn-default btn-xs sacl-hour" data-host="' + S.esc(e.host) + '" data-who="'
                        + S.esc(e.user || e.client) + '" title="' + S.esc(T.allowHourTitle) + '"><i class="fa fa-clock-o"></i> '
                        + S.esc(T.allowHour) + '</button>';
                }
                const user = e.user ? '<br/><small><i class="fa fa-user"></i> ' + S.esc(e.user) + '</small>' : '';
                html += '<tr><td><small>' + S.esc(e.time) + '</small></td><td>' + S.esc(e.client) + user + '</td><td>' + S.esc(e.host)
                    + btn + '</td><td><small>' + S.esc(e.method) + ' ' + S.esc(e.status) + '</small></td><td>' + S.badge(e.verdict)
                    + '</td><td><small>' + S.esc(e.rule) + '</small></td></tr>';
            });
            $('#sacl_log tbody').html(html || S.emptyRow(6));
        }

        /* reset = reload the last lines; else only the lines written since the last call (log/tail offset) */
        function loadLog(reset) {
            const p = filters();
            if (!tailOk) {
                ajaxGet(S.API + 'service/log', p, function (data) {
                    rows = (data && data.rows) || [];
                    render();
                });
                return;
            }
            p.offset = reset ? 0 : offset;
            ajaxGet(S.API + 'log/tail', p, function (data, status) {
                if (status !== 'success' || !data || !$.isArray(data.rows)) {
                    // older backend without log/tail: full reload of service/log
                    tailOk = false;
                    loadLog(true);
                    return;
                }
                const limit = parseInt(p.limit, 10) || 200;
                rows = reset ? data.rows : data.rows.concat(rows);
                rows = rows.slice(0, limit);
                offset = data.offset !== undefined ? data.offset : offset;
                render();
            });
        }

        function loadActive() {
            ajaxGet(S.API + 'log/active', {}, function (data, status) {
                if (status !== 'success' || !data || !$.isArray(data.rows)) {
                    $('#sacl_active tbody').html(S.emptyRow(6, T.activeError));
                    return;
                }
                let html = '';
                $.each(data.rows, function (i, r) {
                    html += '<tr><td>' + S.esc(r.client) + (r.user ? '<br/><small><i class="fa fa-user"></i> ' + S.esc(r.user)
                        + '</small>' : '') + '</td><td>' + S.esc(r.host) + '</td><td><small>' + S.esc(r.method) + ' '
                        + S.esc(r.url) + '</small></td><td><small>' + S.esc(S.when(r.started)) + '</small></td><td class="text-right">'
                        + S.esc(/^\d+(\.\d+)?$/.test(String(r.elapsed)) ? S.duration(r.elapsed) : r.elapsed) + '</td><td class="text-right">'
                        + S.esc(S.bytes(r.bytes)) + '</td></tr>';
                });
                $('#sacl_active tbody').html(html || S.emptyRow(6, T.noActive));
                $('#sacl_active_count').text(data.rows.length);
            });
        }

        function loadLearned() {
            ajaxGet(S.API + 'service/learned', {}, function (data) {
                let html = '';
                $.each((data && data.rows) || [], function (i, r) {
                    html += '<tr><td><input type="checkbox" class="sacl-learn" value="' + S.esc(r.host) + '"></td><td>'
                        + S.esc(r.network) + '</td><td>' + S.esc(r.host) + '</td><td class="text-right">' + S.esc(r.count)
                        + '</td><td><small>' + S.esc((r.clients || []).join(', ')) + '</small></td><td><small>' + S.esc(r.last)
                        + '</small></td></tr>';
                });
                $('#sacl_learned tbody').html(html || S.emptyRow(6));
            });
        }

        function tick() {
            if ($('#log_requests').hasClass('active')) {
                loadLog(false);
            } else if ($('#log_active').hasClass('active')) {
                loadActive();
            }
        }
        function setLive() {
            clearInterval(timer);
            timer = $('#log_live').is(':checked') ? setInterval(tick, 5000) : null;
        }

        $('#log_refresh').click(function () {
            loadLog(true);
        });
        $('#log_q, #log_client, #log_user').on('keyup', function (e) {
            if (e.key === 'Enter') {
                loadLog(true);
            }
        });
        $('#log_verdict, #log_limit').on('change', function () {
            loadLog(true);
        });
        $('#log_live').on('change', setLive);
        $('#active_refresh').click(loadActive);
        $('#learn_refresh').click(loadLearned);
        $('#learn_add').click(function () {
            const hosts = $('.sacl-learn:checked').map(function () { return this.value; }).get();
            if (hosts.length) {
                S.addToList(hosts, loadLearned);
            }
        });
        $('#learn_all').on('change', function () {
            $('.sacl-learn').prop('checked', this.checked);
        });
        $(document).on('click', '.sacl-add', function () {
            S.addToList([$(this).data('host')]);
        });
        $(document).on('click', '.sacl-hour', function () {
            S.allowOneHour(String($(this).data('who')), String($(this).data('host')));
        });

        S.onTab('#log_requests', function () {
            loadLog(true);
        });
        S.onTab('#log_active', loadActive);
        S.onTab('#log_learning', loadLearned);
        setLive();
    });
</script>

<ul class="nav nav-tabs sacl-tabs" data-tabs="tabs">
    <li class="active"><a data-toggle="tab" href="#log_requests">{{ lang._('Requests') }}</a></li>
    <li><a data-toggle="tab" href="#log_active">{{ lang._('Open connections') }} <span class="badge" id="sacl_active_count"></span></a></li>
    <li><a data-toggle="tab" href="#log_learning">{{ lang._('Learning mode') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="log_requests" class="tab-pane fade in active">
        <div class="sacl-pad">
            <div class="sacl-bar">
                <input id="log_q" type="text" class="form-control" placeholder="{{ lang._('Search (name, address, rule)') }}">
                <input id="log_client" type="text" class="form-control" style="width: 10em;" placeholder="{{ lang._('Client IP') }}">
                <input id="log_user" type="text" class="form-control" style="width: 10em;" placeholder="{{ lang._('User') }}">
                <select id="log_verdict" class="form-control">
                    <option value="">{{ lang._('All decisions') }}</option>
                    <option value="allow">{{ lang._('allowed') }}</option>
                    <option value="deny">{{ lang._('refused') }}</option>
                    <option value="learn">{{ lang._('learning') }}</option>
                </select>
                <select id="log_limit" class="form-control">
                    <option>100</option><option selected>200</option><option>500</option><option>2000</option>
                </select>
                <button id="log_refresh" class="btn btn-default" type="button"><i class="fa fa-refresh"></i> {{ lang._('Refresh') }}</button>
                <label><input id="log_live" type="checkbox" checked> {{ lang._('Live (every 5 s)') }}</label>
            </div>
            <p class="text-muted"><small>{{ lang._('Requests of the managed networks, newest first (file /var/log/squid/proxypolicies.log, rotated daily). HTTPS tunnels are written when they close, sometimes minutes later: see "Open connections" for what is running now. + adds a refused name to a domain list; "Allow 1 h" grants a temporary access.') }}</small></p>
            <div class="sacl-table">
                <table id="sacl_log" class="table table-condensed table-striped">
                    <thead><tr><th>{{ lang._('Time') }}</th><th>{{ lang._('Client') }}</th><th>{{ lang._('Name') }}</th>
                        <th>{{ lang._('Request') }}</th><th>{{ lang._('Decision') }}</th><th>{{ lang._('Decided by') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
        </div>
    </div>
    <div id="log_active" class="tab-pane fade in">
        <div class="sacl-pad">
            <p class="text-muted"><small>{{ lang._('Connections open in Squid right now (refreshed every 5 s while Live is ticked on the Requests tab). A long HTTPS tunnel appears here as soon as it starts.') }}</small>
                <button id="active_refresh" class="btn btn-default btn-xs" type="button"><i class="fa fa-refresh"></i> {{ lang._('Refresh') }}</button></p>
            <div class="sacl-table">
                <table id="sacl_active" class="table table-condensed table-striped">
                    <thead><tr><th>{{ lang._('Client') }}</th><th>{{ lang._('Name') }}</th><th>{{ lang._('Request') }}</th>
                        <th>{{ lang._('Started') }}</th><th class="text-right">{{ lang._('Duration') }}</th><th class="text-right">{{ lang._('Data') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
        </div>
    </div>
    <div id="log_learning" class="tab-pane fade in">
        <div class="sacl-pad">
            <p class="text-muted">{{ lang._('Names seen on networks whose default action is "Allow and log (learning mode)". Select them and add them to a domain list, then use that list in an Allow rule and switch the network back to "Deny".') }}
                <button id="learn_refresh" class="btn btn-default btn-xs" type="button"><i class="fa fa-refresh"></i> {{ lang._('Refresh') }}</button></p>
            <div class="sacl-table">
                <table id="sacl_learned" class="table table-condensed">
                    <thead><tr><th><input type="checkbox" id="learn_all"></th><th>{{ lang._('Network') }}</th><th>{{ lang._('Name') }}</th>
                        <th class="text-right">{{ lang._('hits') }}</th><th>{{ lang._('Clients') }}</th><th>{{ lang._('Last seen') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
            <button id="learn_add" class="btn btn-default" type="button"><i class="fa fa-plus"></i> {{ lang._('Add selected to a domain list') }}</button>
        </div>
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
