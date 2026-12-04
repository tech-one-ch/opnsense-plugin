{# Proxy Policies: Reports (top sites, refused, users, clients, per network, requests per hour) #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<style>
    #sacl_chart svg { width: 100%; height: 180px; display: block; }
    #sacl_chart .sacl-axis { font-size: 10px; fill: #888; }
    .sacl-legend span { display: inline-block; width: 10px; height: 10px; margin: 0 4px 0 12px; vertical-align: middle; }
</style>

<script>
    Object.assign(window.SACL_T, {
        requests: '{{ lang._('requests')|escape_js }}',
        noData: '{{ lang._('No data for this period.')|escape_js }}',
        reportError: '{{ lang._('The report cannot be computed.')|escape_js }}'
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;
        const SVGNS = 'http://www.w3.org/2000/svg';

        function svgEl(name, attrs, text) {
            const el = document.createElementNS(SVGNS, name);
            $.each(attrs || {}, function (k, v) {
                el.setAttribute(k, v);
            });
            if (text !== undefined) {
                el.textContent = text;
            }
            return el;
        }

        function bucketLabel(t, period) {
            if (/^\d{9,}$/.test(String(t))) {
                const d = new Date(Number(t) * 1000);
                const hh = (d.getHours() < 10 ? '0' : '') + d.getHours() + 'h';
                return period === '24h' ? hh : (d.getDate() + '/' + (d.getMonth() + 1) + ' ' + hh);
            }
            return String(t);
        }

        /* stacked bars (allowed + refused) per time bucket, plain SVG */
        function chart(hourly, period) {
            const $c = $('#sacl_chart').empty();
            if (!hourly || !hourly.length) {
                $c.append($('<p class="text-muted"/>').text(T.noData));
                return;
            }
            const W = 800, H = 180, L = 40, B = 20, top = 8;
            const max = Math.max(1, Math.max.apply(null, hourly.map(function (h) {
                return (Number(h.allow) || 0) + (Number(h.deny) || 0);
            })));
            const svg = svgEl('svg', {viewBox: '0 0 ' + W + ' ' + H, preserveAspectRatio: 'none', role: 'img'});
            const bw = (W - L) / hourly.length;
            const scale = (H - B - top) / max;
            [0, 0.5, 1].forEach(function (f) {
                const y = H - B - f * max * scale;
                svg.appendChild(svgEl('line', {x1: L, x2: W, y1: y, y2: y, stroke: '#888', 'stroke-opacity': 0.25}));
                svg.appendChild(svgEl('text', {x: L - 4, y: y + 3, 'text-anchor': 'end', 'class': 'sacl-axis'}, String(Math.round(f * max))));
            });
            const every = Math.max(1, Math.ceil(hourly.length / 8));
            hourly.forEach(function (h, i) {
                const a = Number(h.allow) || 0, d = Number(h.deny) || 0;
                const x = L + i * bw + bw * 0.1, w = Math.max(1, bw * 0.8);
                const label = bucketLabel(h.t, period);
                const g = svgEl('g');
                g.appendChild(svgEl('title', {}, label + ': ' + T.allow + ' ' + a + ', ' + T.deny + ' ' + d));
                g.appendChild(svgEl('rect', {x: x, width: w, y: H - B - a * scale, height: a * scale, fill: '#5cb85c'}));
                g.appendChild(svgEl('rect', {x: x, width: w, y: H - B - (a + d) * scale, height: d * scale, fill: '#d9534f'}));
                svg.appendChild(g);
                if (i % every === 0) {
                    svg.appendChild(svgEl('text', {x: x + w / 2, y: H - 6, 'text-anchor': 'middle', 'class': 'sacl-axis'}, label));
                }
            });
            $c.append(svg);
        }

        function table(id, rows, cols, addBtn) {
            let html = '';
            $.each(rows || [], function (i, r) {
                html += '<tr>' + cols.map(function (c) {
                    const v = c === 'bytes' ? S.bytes(r[c]) : r[c];
                    return '<td' + (c === 'count' || c === 'bytes' || c === 'allow' || c === 'deny' ? ' class="text-right"' : '') + '>'
                        + S.esc(v) + (addBtn && c === 'host' ? ' <button type="button" class="btn btn-default btn-xs sacl-add" data-host="'
                            + S.esc(v) + '" title="' + S.esc(T.addTitle) + '"><i class="fa fa-plus"></i></button>' : '') + '</td>';
                }).join('') + '</tr>';
            });
            $('#' + id + ' tbody').html(html || S.emptyRow(cols.length));
        }

        function load() {
            const period = $('#rep_period').val();
            $('#rep_spin').show();
            ajaxGet(S.API + 'reports/get', {period: period, network: $('#rep_network').val()}, function (data, status) {
                $('#rep_spin').hide();
                if (status !== 'success' || !data || !data.totals) {
                    $('#rep_error').show().text(S.plain(data && data.message) || T.reportError);
                    return;
                }
                $('#rep_error').hide();
                $('#rep_allow').text(data.totals.allow || 0);
                $('#rep_deny').text(data.totals.deny || 0);
                $('#rep_learn').text(data.totals.learn || 0);
                $('#rep_bytes').text(S.bytes(data.totals.bytes));
                chart(data.hourly, period);
                table('rep_sites', data.top_sites, ['host', 'count', 'bytes']);
                table('rep_denied', data.top_denied, ['host', 'count'], true);
                table('rep_users', data.top_users, ['user', 'count', 'bytes']);
                table('rep_clients', data.top_clients, ['client', 'count', 'bytes']);
                table('rep_networks', data.per_network, ['network', 'allow', 'deny']);
            });
        }

        S.status().done(function (st) {
            $.each(st.networks || [], function (i, n) {
                $('#rep_network').append($('<option/>').val(n.interface).text(n.label + (n.label !== n.interface ? ' (' + n.interface + ')' : '')));
            });
        });
        $('#rep_period, #rep_network').on('change', load);
        $('#rep_refresh').click(load);
        $(document).on('click', '#rep_denied .sacl-add', function () {
            S.addToList([$(this).data('host')]);
        });
        load();
    });
</script>

<div class="content-box">
    <div class="sacl-pad">
        <div class="sacl-bar">
            <select id="rep_period" class="form-control">
                <option value="24h">{{ lang._('Last 24 hours') }}</option>
                <option value="7d">{{ lang._('Last 7 days') }}</option>
                <option value="30d">{{ lang._('Last 30 days') }}</option>
            </select>
            <select id="rep_network" class="form-control">
                <option value="">{{ lang._('All networks') }}</option>
            </select>
            <button id="rep_refresh" class="btn btn-default" type="button"><i class="fa fa-refresh"></i> {{ lang._('Refresh') }}</button>
            <i id="rep_spin" class="fa fa-spinner fa-pulse" style="display: none;"></i>
        </div>
        <div id="rep_error" class="alert alert-warning" style="display: none;"></div>

        <div class="row">
            <div class="col-xs-6 col-sm-3 sacl-tile"><div class="sacl-num text-success" id="rep_allow">-</div>{{ lang._('allowed') }}</div>
            <div class="col-xs-6 col-sm-3 sacl-tile"><div class="sacl-num text-danger" id="rep_deny">-</div>{{ lang._('refused') }}</div>
            <div class="col-xs-6 col-sm-3 sacl-tile"><div class="sacl-num text-info" id="rep_learn">-</div>{{ lang._('learning') }}</div>
            <div class="col-xs-6 col-sm-3 sacl-tile"><div class="sacl-num" id="rep_bytes">-</div>{{ lang._('Data') }}</div>
        </div>

        <h4>{{ lang._('Requests over time') }}
            <small class="sacl-legend"><span style="background: #5cb85c;"></span>{{ lang._('allowed') }}<span style="background: #d9534f;"></span>{{ lang._('refused') }}</small></h4>
        <div id="sacl_chart"></div>

        <div class="row">
            <div class="col-md-6 sacl-table">
                <h4>{{ lang._('Top sites') }}</h4>
                <table id="rep_sites" class="table table-condensed table-striped">
                    <thead><tr><th>{{ lang._('Name') }}</th><th class="text-right">{{ lang._('requests') }}</th><th class="text-right">{{ lang._('Data') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
            <div class="col-md-6 sacl-table">
                <h4>{{ lang._('Most refused names') }}</h4>
                <table id="rep_denied" class="table table-condensed table-striped">
                    <thead><tr><th>{{ lang._('Name') }}</th><th class="text-right">{{ lang._('requests') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
        </div>
        <div class="row">
            <div class="col-md-6 sacl-table">
                <h4>{{ lang._('Top users') }}</h4>
                <table id="rep_users" class="table table-condensed table-striped">
                    <thead><tr><th>{{ lang._('User') }}</th><th class="text-right">{{ lang._('requests') }}</th><th class="text-right">{{ lang._('Data') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
            <div class="col-md-6 sacl-table">
                <h4>{{ lang._('Top clients') }}</h4>
                <table id="rep_clients" class="table table-condensed table-striped">
                    <thead><tr><th>{{ lang._('Client') }}</th><th class="text-right">{{ lang._('requests') }}</th><th class="text-right">{{ lang._('Data') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
        </div>
        <div class="row">
            <div class="col-md-6 sacl-table">
                <h4>{{ lang._('Per network') }}</h4>
                <table id="rep_networks" class="table table-condensed table-striped">
                    <thead><tr><th>{{ lang._('Network') }}</th><th class="text-right">{{ lang._('allowed') }}</th><th class="text-right">{{ lang._('refused') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
        </div>
        <p class="text-muted"><small>{{ lang._('Computed from the plugin log and its rotated files (kept as configured for the log rotation). Users only appear for networks set to Active Directory.') }}</small></p>
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
