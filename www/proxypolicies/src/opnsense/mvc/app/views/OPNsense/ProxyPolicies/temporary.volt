{# Proxy Policies: Temporary access (grants checked by an external ACL helper, no Apply needed) #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<script>
    Object.assign(window.SACL_T, {
        anySite: '{{ lang._('every site')|escape_js }}',
        delConfirm: '{{ lang._('End this temporary access now?')|escape_js }}',
        expired: '{{ lang._('expired')|escape_js }}',
        needWho: '{{ lang._('Enter a client IPv4 address or an Active Directory user.')|escape_js }}',
        needTarget: '{{ lang._('Enter a site (www.example.com, .example.com with its subdomains) or * for every site.')|escape_js }}',
        end: '{{ lang._('End now')|escape_js }}'
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;

        function load() {
            ajaxGet(S.API + 'temp/search', {}, function (data) {
                let html = '';
                $.each((data && data.rows) || [], function (i, r) {
                    const left = r.remaining !== undefined && r.remaining !== null && r.remaining !== ''
                        ? (/^\d+$/.test(String(r.remaining)) ? (Number(r.remaining) > 0 ? S.duration(r.remaining) : T.expired) : r.remaining)
                        : '';
                    html += '<tr><td>' + S.esc(r.who) + '</td><td>' + (r.target === '*' ? '<i>' + S.esc(T.anySite) + '</i>' : '<code>'
                        + S.esc(r.target) + '</code>') + '</td><td>' + S.esc(S.when(r.expires)) + '</td><td>' + S.esc(left)
                        + '</td><td>' + S.esc(r.comment) + '</td><td><small>' + S.esc(S.when(r.created)) + '</small></td>'
                        + '<td class="text-right"><button type="button" class="btn btn-default btn-xs sacl-temp-del" data-id="' + S.esc(r.id)
                        + '" title="' + S.esc(T.end) + '"><i class="fa fa-trash-o"></i></button></td></tr>';
                });
                $('#sacl_temp tbody').html(html || S.emptyRow(7));
            });
        }

        ajaxGet(S.API + 'settings/get', {}, function (data) {
            const m = data && data.proxypolicies && data.proxypolicies.general ? data.proxypolicies.general.temp_minutes : '';
            $('#temp_minutes').val(m || 60);
        });

        $('#temp_add').click(function () {
            const who = $.trim($('#temp_who').val()), target = $.trim($('#temp_target').val());
            if (!who) {
                S.alert(T.needWho);
                return;
            }
            if (!target) {
                S.alert(T.needTarget);
                return;
            }
            S.tempAdd(who, target, $('#temp_minutes').val(), $('#temp_comment').val(), function () {
                $('#temp_who, #temp_target, #temp_comment').val('');
                load();
            });
        });
        $(document).on('click', '.sacl-temp-del', function () {
            const id = $(this).data('id');
            S.confirm(T.end, T.delConfirm, function () {
                ajaxCall(S.API + 'temp/del/' + encodeURIComponent(id), {}, function (res) {
                    S.showApplyResult(res);
                    load();
                });
            });
        });
        $('#temp_refresh').click(load);
        load();
        setInterval(load, 30000);
    });
</script>

<div class="content-box">
    <div class="sacl-pad">
        <p class="text-muted">{{ lang._('Let a client or a user reach a site (or every site) for a limited time, before every rule. It works at once, without Apply, and ends by itself. Useful for a one-off need or while a domain list is being built.') }}</p>
        <h4>{{ lang._('Grant a temporary access') }}</h4>
        <div class="sacl-bar">
            <input id="temp_who" type="text" class="form-control" placeholder="{{ lang._('Client IP or AD user') }}">
            <input id="temp_target" type="text" class="form-control" style="min-width: 16em;" placeholder="{{ lang._('Site, .domain or * (every site)') }}">
            <label>{{ lang._('Minutes') }} <input id="temp_minutes" type="number" min="5" max="10080" class="form-control" style="width: 7em; display: inline-block;"></label>
            <input id="temp_comment" type="text" class="form-control" placeholder="{{ lang._('Reason (optional)') }}">
            <button id="temp_add" class="btn btn-primary" type="button"><i class="fa fa-clock-o"></i> {{ lang._('Grant') }}</button>
        </div>
        <p class="text-muted"><small>{{ lang._('A user name only matches explicit clients of networks set to Active Directory. A leading dot (.example.com) also covers the subdomains.') }}</small></p>

        <h4>{{ lang._('Active temporary access') }} <button id="temp_refresh" class="btn btn-default btn-xs" type="button"><i class="fa fa-refresh"></i></button></h4>
        <div class="sacl-table">
            <table id="sacl_temp" class="table table-condensed table-striped">
                <thead><tr><th>{{ lang._('Client or user') }}</th><th>{{ lang._('Site') }}</th><th>{{ lang._('Until') }}</th>
                    <th>{{ lang._('Remaining') }}</th><th>{{ lang._('Reason') }}</th><th>{{ lang._('Created') }}</th><th></th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
