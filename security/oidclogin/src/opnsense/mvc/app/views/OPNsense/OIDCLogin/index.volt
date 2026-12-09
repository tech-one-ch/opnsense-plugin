{# OIDC Login: providers (System > Access > OIDC Login) #}

<script>
    $(function () {
        const API = '/api/oidclogin/settings/';
        const T = {
            callback: '{{ lang._('Callback URL to register at the provider (redirect URI):')|escape_js }}',
            noCallback: '{{ lang._('This host name is not accepted for single sign-on (DNS rebind check): open the GUI with its IP address or one of its names (System > Settings > Administration, alternate host names).')|escape_js }}',
            selected: '{{ lang._('Selected as authentication server in System > Settings > Administration:')|escape_js }}',
            none: '{{ lang._('none: no provider is shown on the login page.')|escape_js }}',
            noLocal: '{{ lang._('"Local Database" is not selected there: password login is disabled for every user (single sign-on only). Keep console access or another administrator account to recover.')|escape_js }}',
            test: '{{ lang._('Test')|escape_js }}',
            testTitle: '{{ lang._('Provider test')|escape_js }}',
            ok: '{{ lang._('The provider answers.')|escape_js }}',
            failed: '{{ lang._('Test failed:')|escape_js }}',
            issuer: '{{ lang._('Issuer')|escape_js }}',
            algorithms: '{{ lang._('ID token algorithms')|escape_js }}',
            keys: '{{ lang._('Signing keys')|escape_js }}',
            close: '{{ lang._('Close')|escape_js }}',
            orphan: '{{ lang._('orphaned')|escape_js }}',
            orphanTitle: '{{ lang._('The local user of this binding was deleted, or deleted and created again: this provider account is refused. Delete the binding, or save it again if the user with this name is the same person.')|escape_js }}',
            pending: '{{ lang._('not used yet')|escape_js }}',
            pendingTitle: '{{ lang._('Added in advance: the local user is recorded at the first login.')|escape_js }}'
        };
        let names = {};

        /* the translator HTML-escapes its strings: back to plain text for .text() */
        function plain(t) {
            return String(t).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&amp;/g, '&');
        }

        function text(t) {
            return $('<div/>').text(plain(t)).html();
        }
        $.each(T, function (k, v) {
            T[k] = plain(v);
        });

        function loadStatus() {
            ajaxGet(API + 'status', {}, function (st) {
                const $box = $('#oidcStatus').empty();
                if (st.callback) {
                    $box.append($('<p/>').append(text(T.callback) + ' ', $('<code/>').text(st.callback)));
                } else {
                    $box.append($('<p class="text-danger"/>').text(T.noCallback));
                }
                const sel = (st.servers || []).filter(function (s) { return s.indexOf('oidc-') === 0; })
                    .map(function (s) { return names[s.substring(5)] || s; });
                $box.append($('<p/>').text(T.selected + ' ' + (sel.length ? sel.join(', ') : T.none)));
                if (!st.local_database) {
                    $box.append($('<p class="text-warning"/>').text(T.noLocal));
                }
            });
        }

        /* the default cell formatter of the core prints values as HTML: escape them (values from the provider,
           e.g. the subject, end up in these grids) */
        function escaped(column, row) {
            const v = row['%' + column.id] ?? row[column.id];
            return $('<div/>').text(v === undefined || v === null ? '' : String(v)).html();
        }

        $('#{{ formGridProvider["table_id"] }}').UIBootgrid({
            search: API + 'search_provider',
            get: API + 'get_provider/',
            set: API + 'set_provider/',
            add: API + 'add_provider/',
            del: API + 'del_provider/',
            toggle: API + 'toggle_provider/',
            options: {
                formatters: {
                    default: escaped,
                    commands: function (column, row) {
                        return '<button type="button" class="btn btn-xs btn-default command-edit bootgrid-tooltip" data-row-id="' + row.uuid + '"><span class="fa fa-fw fa-pencil"></span></button> ' +
                            '<button type="button" class="btn btn-xs btn-default command-copy bootgrid-tooltip" data-row-id="' + row.uuid + '"><span class="fa fa-fw fa-clone"></span></button> ' +
                            '<button type="button" class="btn btn-xs btn-default command-delete bootgrid-tooltip" data-row-id="' + row.uuid + '"><span class="fa fa-fw fa-trash-o"></span></button> ' +
                            '<button type="button" class="btn btn-xs btn-default oidc-test" data-row-id="' + row.uuid + '" title="' + text(T.test) + '"><span class="fa fa-fw fa-plug"></span></button>';
                    }
                }
            }
        }).on('loaded.rs.jquery.bootgrid', function () {
            names = {};
            $.each($(this).bootgrid('getCurrentRows'), function (i, row) {
                names[row.uuid] = row.name;
            });
            loadStatus();
        });

        $('#{{ formGridBinding["table_id"] }}').UIBootgrid({
            search: API + 'search_binding',
            get: API + 'get_binding/',
            set: API + 'set_binding/',
            add: API + 'add_binding/',
            del: API + 'del_binding/',
            options: {
                formatters: {
                    default: function (column, row) {
                        let cell = escaped(column, row);
                        if (column.id === 'username' && row.state === 'orphan') {
                            cell += ' <span class="label label-danger" title="' + text(T.orphanTitle) + '">' + text(T.orphan) + '</span>';
                        } else if (column.id === 'username' && row.state === 'pending') {
                            cell += ' <span class="label label-default" title="' + text(T.pendingTitle) + '">' + text(T.pending) + '</span>';
                        }
                        return cell;
                    },
                    commands: function (column, row) {
                        return '<button type="button" class="btn btn-xs btn-default command-edit bootgrid-tooltip" data-row-id="' + row.uuid + '"><span class="fa fa-fw fa-pencil"></span></button> ' +
                            '<button type="button" class="btn btn-xs btn-default command-delete bootgrid-tooltip" data-row-id="' + row.uuid + '"><span class="fa fa-fw fa-trash-o"></span></button>';
                    }
                }
            }
        });

        $(document).on('click', '.oidc-test', function () {
            const uuid = $(this).data('row-id');
            ajaxCall(API + 'test_provider/' + uuid, {}, function (res) {
                const $m = $('<div/>');
                if (res.status === 'ok') {
                    $m.append($('<p class="text-success"/>').text(T.ok));
                    const $dl = $('<dl class="dl-horizontal"/>');
                    [[T.issuer, res.issuer], [T.algorithms, res.algorithms], [T.keys, String(res.keys)]].forEach(function (kv) {
                        $dl.append($('<dt/>').text(kv[0]), $('<dd/>').text(kv[1]));
                    });
                    $m.append($dl);
                    if (res.callback) {
                        $m.append($('<p/>').append(text(T.callback) + ' ', $('<code/>').text(res.callback)));
                    }
                    (res.warnings || []).forEach(function (w) {
                        $m.append($('<p class="text-warning"/>').text(w));
                    });
                } else {
                    $m.append($('<p class="text-danger"/>').text(T.failed + ' ' + (res.message || '')));
                }
                BootstrapDialog.show({
                    title: T.testTitle,
                    message: $m,
                    type: res.status === 'ok' ? BootstrapDialog.TYPE_INFO : BootstrapDialog.TYPE_DANGER,
                    buttons: [{label: T.close, action: function (d) { d.close(); }}]
                });
            });
        });
    });
</script>

<div class="content-box">
    <div class="alert alert-info" role="alert" style="margin: 10px;">
        {{ lang._('Log in to this web GUI with an OpenID Connect provider (authentik, Keycloak, Microsoft Entra ID...). Each enabled provider becomes an authentication server: select it in System > Settings > Administration (Authentication, Server) to show it on the login page. Privileges come from the local user and its groups.') }}
        <div id="oidcStatus" style="margin-top: 10px;"></div>
    </div>
    {{ partial('layout_partials/base_bootgrid_table', formGridProvider) }}
</div>

<div class="content-box" style="margin-top: 20px;">
    <div class="alert alert-info" role="alert" style="margin: 10px;">
        <b>{{ lang._('Bound users') }}</b>:
        {{ lang._('provider account (subject) of each local user, recorded at its first login or added here in advance. Delete a line to allow another provider account to log in as this user (e.g. account recreated at the provider).') }}
    </div>
    {{ partial('layout_partials/base_bootgrid_table', formGridBinding) }}
</div>

{{ partial('layout_partials/base_dialog', ['fields': formDialogProvider, 'id': formGridProvider['edit_dialog_id'], 'label': lang._('Edit provider')]) }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogBinding, 'id': formGridBinding['edit_dialog_id'], 'label': lang._('Edit binding')]) }}
