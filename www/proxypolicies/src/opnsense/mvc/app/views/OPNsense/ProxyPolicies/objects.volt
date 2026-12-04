{# Proxy Policies: Objects (client groups, domain lists, schedules, shared explicit proxy addresses) #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<script>
    Object.assign(window.SACL_T, {
        fetching: '{{ lang._('Downloading...')|escape_js }}',
        fetchDone: '{{ lang._('Download finished.')|escape_js }}',
        catalog: '{{ lang._('Add from catalog')|escape_js }}',
        catalogHelp: '{{ lang._('Ready-made domain lists (categories) downloaded from the Internet. Adding one creates a domain list with its URL (refreshed every 24 h); use it in a rule, then press Apply.')|escape_js }}',
        installed: '{{ lang._('added')|escape_js }}',
        catalogAdded: '{{ lang._('Domain list created. Use it in a rule, then press Apply (the list is downloaded after Apply).')|escape_js }}',
        catalogEmpty: '{{ lang._('The catalog is empty or not available.')|escape_js }}',
        close: '{{ lang._('Close')|escape_js }}',
        name: '{{ lang._('Name')|escape_js }}',
        description: '{{ lang._('Description')|escape_js }}',
        size: '{{ lang._('entries')|escape_js }}'
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;
        const LISTS = '{{ formGridDomainList["table_id"] }}';
        S.grid('{{ formGridClient["table_id"] }}', 'client');
        S.grid(LISTS, 'domain_list');
        S.grid('{{ formGridSchedule["table_id"] }}', 'schedule');
        S.grid('{{ formGridAddress["table_id"] }}', 'address');

        /* download state of the lists with a URL */
        function loadLists() {
            ajaxGet(S.API + 'service/lists', {}, function (data) {
                const rows = (data && data.rows) || [];
                $('#sacl_remote').toggle(rows.length > 0);
                let html = '';
                $.each(rows, function (i, r) {
                    html += '<tr' + (r.enabled ? '' : ' class="text-muted"') + '><td>' + S.esc(r.name) + '</td><td><small>'
                        + S.esc(r.url) + '</small></td><td class="text-right">' + S.esc(r.count) + '</td><td><small>' + S.esc(r.checked)
                        + '</small></td><td><small>' + S.esc(r.updated) + '</small></td><td>'
                        + (r.error ? '<span class="text-danger">' + S.esc(r.error) + '</span>'
                            : (r.checked ? '<i class="fa fa-check text-success"></i>' : '')) + '</td></tr>';
                });
                $('#sacl_remote tbody').html(html);
            });
        }
        $('#' + LISTS).on('loaded.rs.jquery.bootgrid', loadLists);
        $(document).on('proxypolicies-lists-changed', function () {
            S.reloadGrid(LISTS);
        });
        $('#remote_fetch').click(function () {
            const $b = $(this).prop('disabled', true);
            $('#remote_state').text(T.fetching);
            ajaxCall(S.API + 'service/fetch', {}, function (data) {
                $b.prop('disabled', false);
                $('#remote_state').text(data && data.status === 'ok' ? T.fetchDone : '');
                if (!data || data.status !== 'ok') {
                    S.showApplyResult({status: 'failed', message: (data && (data.message || (data.errors || []).join('\n'))) || '?'});
                }
                loadLists();
            });
        });

        /* categories catalog */
        $('#catalog_open').click(function () {
            ajaxGet(S.API + 'categories/list', {}, function (data) {
                const rows = (data && data.rows) || [];
                let added = false;
                const $body = $('<div/>').append($('<p class="text-muted"/>').text(T.catalogHelp));
                if (!rows.length) {
                    $body.append($('<p/>').text(T.catalogEmpty));
                } else {
                    const $tbl = $('<table class="table table-condensed table-striped"/>').append($('<thead/>').append($('<tr/>').append(
                        $('<th/>').text(T.name), $('<th/>').text(T.description), $('<th class="text-right"/>').text(T.size), $('<th/>'))));
                    const $tb = $('<tbody/>').appendTo($tbl);
                    $.each(rows, function (i, r) {
                        const $btn = $('<button type="button" class="btn btn-xs"/>');
                        if (r.installed) {
                            $btn.addClass('btn-default').prop('disabled', true).text(T.installed);
                        } else {
                            $btn.addClass('btn-primary').append($('<i class="fa fa-plus"/>'), ' ', document.createTextNode(T.add))
                                .click(function () {
                                    $btn.prop('disabled', true);
                                    ajaxCall(S.API + 'categories/add', {id: r.id}, function (res) {
                                        if (res && res.status === 'ok') {
                                            added = true;
                                            $btn.removeClass('btn-primary').addClass('btn-default').text(T.installed);
                                            S.reloadGrid(LISTS);
                                            S.loadPending(true);
                                        } else {
                                            $btn.prop('disabled', false);
                                            S.showApplyResult(res || {status: 'failed'});
                                        }
                                    });
                                });
                        }
                        $tb.append($('<tr/>').append(
                            $('<td/>').append($('<b/>').text(S.plain(r.name)), r.url ? [$('<br/>'), $('<small class="text-muted"/>').text(S.plain(r.url))] : ''),
                            $('<td/>').text(S.plain(r.description || '')),
                            $('<td class="text-right"/>').text(r.size !== undefined && r.size !== null ? r.size : ''),
                            $('<td class="text-right"/>').append($btn)));
                    });
                    $body.append($('<div class="sacl-table"/>').append($tbl));
                }
                BootstrapDialog.show({
                    title: T.catalog, message: $body, size: BootstrapDialog.SIZE_WIDE,
                    buttons: [{label: T.close, action: function (d) {
                        d.close();
                        if (added) {
                            S.alert(T.catalogAdded);
                        }
                    }}]
                });
            });
        });
    });
</script>

<ul class="nav nav-tabs sacl-tabs" data-tabs="tabs">
    <li class="active"><a data-toggle="tab" href="#obj_clients">{{ lang._('Client groups') }}</a></li>
    <li><a data-toggle="tab" href="#obj_domainlists">{{ lang._('Domain lists') }}</a></li>
    <li><a data-toggle="tab" href="#obj_schedules">{{ lang._('Schedules') }}</a></li>
    <li><a data-toggle="tab" href="#obj_addresses">{{ lang._('Explicit proxy addresses') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="obj_clients" class="tab-pane fade in active">
        <div class="alert alert-info" role="alert" style="margin: 10px;">
            {{ lang._('Client groups name devices by IP address, network, MAC address, DHCP host or firewall alias. Use them in rules, and in networks as clients without authentication.') }}
        </div>
        {{ partial('layout_partials/base_bootgrid_table', formGridClient) }}
    </div>
    <div id="obj_domainlists" class="tab-pane fade in">
        <div class="alert alert-info" role="alert" style="margin: 10px;">
            {{ lang._('Domain lists are the destinations of the rules and exceptions: typed by hand, downloaded from a URL, or added from the catalog.') }}
            <br/><button id="catalog_open" type="button" class="btn btn-default btn-sm" style="margin-top: 6px;"><i class="fa fa-book"></i> {{ lang._('Add from catalog') }}</button>
        </div>
        {{ partial('layout_partials/base_bootgrid_table', formGridDomainList) }}
        <div id="sacl_remote" class="sacl-pad" style="display: none;">
            <h4>{{ lang._('Downloaded lists') }}</h4>
            <div class="sacl-table">
                <table class="table table-condensed">
                    <thead><tr><th>{{ lang._('Name') }}</th><th>URL</th><th class="text-right">{{ lang._('entries') }}</th>
                        <th>{{ lang._('Last check') }}</th><th>{{ lang._('Last change') }}</th><th>{{ lang._('Error') }}</th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
            <button id="remote_fetch" class="btn btn-default" type="button"><i class="fa fa-download"></i> {{ lang._('Download now') }}</button>
            <span id="remote_state" class="text-muted"></span>
            <p class="text-muted">{{ lang._('Save and Apply a new list first (Squid must know the file). Downloads replace the list content without applying other pending changes.') }}</p>
        </div>
    </div>
    <div id="obj_schedules" class="tab-pane fade in">
        <div class="alert alert-info" role="alert" style="margin: 10px;">
            {{ lang._('Schedules limit a rule to some days and hours (firewall time).') }}
        </div>
        {{ partial('layout_partials/base_bootgrid_table', formGridSchedule) }}
    </div>
    <div id="obj_addresses" class="tab-pane fade in">
        <div class="alert alert-info" role="alert" style="margin: 10px;">
            {{ lang._('Optional. An address shared by several networks for the explicit proxy, chosen in each network (Networks page). One address and one DNS name for all networks is what Active Directory single sign-on (Kerberos) needs. Without it, each network uses the address of its interface.') }}
        </div>
        {{ partial('layout_partials/base_bootgrid_table', formGridAddress) }}
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogClient, 'id': formGridClient['edit_dialog_id'], 'label': lang._('Edit client group')]) }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogDomainList, 'id': formGridDomainList['edit_dialog_id'], 'label': lang._('Edit domain list')]) }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogSchedule, 'id': formGridSchedule['edit_dialog_id'], 'label': lang._('Edit schedule')]) }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogAddress, 'id': formGridAddress['edit_dialog_id'], 'label': lang._('Edit explicit proxy address')]) }}
