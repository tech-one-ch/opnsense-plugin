{# Proxy Policies: Settings (general, block page, Active Directory, Squid engine, backup, generated configuration) #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<script>
    Object.assign(window.SACL_T, {
        saved: '{{ lang._('Saved. Press Apply to use the changes.')|escape_js }}',
        invalid: '{{ lang._('Some values are not valid: see the fields marked in red.')|escape_js }}',
        createCa: '{{ lang._('Create a CA')|escape_js }}',
        createCaConfirm: '{{ lang._('Create a new certificate authority (System > Trust > Authorities) for the transparent HTTPS intercept and select it here? It never needs to be installed on the clients.')|escape_js }}',
        caCreated: '{{ lang._('Certificate authority created and selected. Press Apply.')|escape_js }}',
        ktPresent: '{{ lang._('Keytab installed:')|escape_js }}',
        ktMissing: '{{ lang._('No keytab installed.')|escape_js }}',
        ktChoose: '{{ lang._('Choose the keytab file first.')|escape_js }}',
        ktUploaded: '{{ lang._('Keytab installed. Test it, then press Apply.')|escape_js }}',
        entries: '{{ lang._('entries')|escape_js }}',
        empty: '{{ lang._('(empty)')|escape_js }}',
        osOk: '{{ lang._('The Squid settings match what the plugin needs.')|escape_js }}',
        osDiff: '{{ lang._('Some Squid settings differ from what the plugin needs: Apply sets them.')|escape_js }}',
        osError: '{{ lang._('The Squid settings cannot be read.')|escape_js }}',
        importChoose: '{{ lang._('Choose the backup file first.')|escape_js }}',
        importConfirm: '{{ lang._('Replace ALL the settings of the plugin (networks, rules, objects, settings) by the content of this file? The current settings are lost unless you exported them. The keytab is not part of a backup.')|escape_js }}',
        importDone: '{{ lang._('Settings imported. Check them, then press Apply.')|escape_js }}',
        importTitle: '{{ lang._('Import')|escape_js }}',
        joinTitle: '{{ lang._('Join the domain')|escape_js }}',
        leaveTitle: '{{ lang._('Leave the domain')|escape_js }}',
        joinHelp: '{{ lang._('Account allowed to add computers to the domain (by default any domain user can add up to 10). The password is only used for this operation: it is never stored.')|escape_js }}',
        leaveHelp: '{{ lang._('Account allowed to delete the computer account. The password is only used for this operation: it is never stored.')|escape_js }}',
        joinUser: '{{ lang._('User name')|escape_js }}',
        joinPassword: '{{ lang._('Password')|escape_js }}',
        joinRun: '{{ lang._('Join')|escape_js }}',
        leaveRun: '{{ lang._('Delete the computer account')|escape_js }}',
        cancel: '{{ lang._('Cancel')|escape_js }}',
        joined: '{{ lang._('Joined as computer %s in %s since %s, password changed %s.')|escape_js }}',
        notJoined: '{{ lang._('Not joined. Join creates the computer account %s with the service names: %s.')|escape_js }}',
        noNames: '{{ lang._('The explicit proxy has no DNS name yet: use a shared address with a DNS name (Objects > Explicit proxy addresses) before joining.')|escape_js }}',
        noMsktutil: '{{ lang._('msktutil is missing: reinstall the plugin package.')|escape_js }}'
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;
        const FORMS = ['frm_general', 'frm_general-block', 'frm_general-ad'];

        function loadForms() {
            return mapDataToFormUI({'frm_general': S.API + 'settings/get'}).done(function () {
                formatTokenizersUI();
                $('.selectpicker').selectpicker('refresh');
            });
        }

        /* the three forms are one model section: save them in one call, show the first invalid field */
        function saveAll() {
            const df = $.Deferred();
            let data = {};
            $.each(FORMS, function (i, f) {
                data = $.extend(true, data, getFormData(f));
            });
            ajaxCall(S.API + 'settings/set', data, function (res, status) {
                const validations = res && res.validations;
                $.each(FORMS, function (i, f) {
                    handleFormValidation(f, validations);
                });
                if (status !== 'success' || !res || validations) {
                    const $err = $('.sacl-settings .has-error').first();
                    const pane = $err.closest('.tab-pane').attr('id');
                    if (pane) {
                        $('.sacl-tabs a[href="#' + pane + '"]').tab('show');
                    }
                    S.alert(T.invalid);
                    df.reject();
                } else {
                    df.resolve(res);
                }
            });
            return df.promise();
        }
        window.saclBeforeApply = saveAll;

        $('.sacl-save').click(function () {
            saveAll().done(function () {
                S.alert(T.saved);
                S.loadPending(true);
            });
        });

        /* "Create a CA" next to the CA field */
        const $caCell = $('[id="proxypolicies.general.ca"]').closest('td');
        $('#sacl_create_ca').appendTo($caCell.length ? $caCell : $('#sacl_ca_holder')).show();
        $('#sacl_create_ca').click(function () {
            S.confirm(T.createCa, T.createCaConfirm, function () {
                saveAll().done(function () {
                    ajaxCall(S.API + 'service/create_ca', {}, function (res) {
                        if (!res || res.status !== 'ok') {
                            S.showApplyResult(res || {status: 'failed'});
                            return;
                        }
                        loadForms().done(function () {
                            if (res.ref) {
                                $('[id="proxypolicies.general.ca"]').val(res.ref).selectpicker('refresh');
                            }
                            S.alert(res.message || T.caCreated);
                            S.loadPending(true);
                        });
                    });
                });
            });
        });

        /* Active Directory: keytab status, upload (base64), test with the saved settings */
        function loadKeytab() {
            ajaxGet(S.API + 'service/keytab', {}, function (d) {
                if (!d) {
                    return;
                }
                const names = $.map(d.principals || [], function (p) {
                    return p.principal + ' (kvno ' + p.kvno + ')';
                }).join(', ');
                $('#sacl_kt_status').html(d.present
                    ? '<i class="fa fa-check-circle text-success"></i> ' + S.esc(T.ktPresent) + ' ' + S.esc(names) + ' - ' + S.esc(d.updated)
                    : '<i class="fa fa-exclamation-triangle text-warning"></i> ' + S.esc(T.ktMissing));
            });
        }
        /* Active Directory: computer account (join / leave through msktutil) */
        function stepsHtml(res) {
            let html = '';
            $.each((res && res.steps) || [], function (i, st) {
                html += '<div class="sacl-check"><i class="fa ' + (st.ok ? 'fa-check-circle text-success'
                    : 'fa-times-circle text-danger') + '"></i> ' + S.esc(st.text)
                    + (st.detail ? '<pre style="white-space: pre-wrap;">' + S.esc(st.detail) + '</pre>' : '') + '</div>';
            });
            return html || S.esc((res && res.message) || T.failed);
        }
        function fmt(text) {
            const args = Array.prototype.slice.call(arguments, 1);
            return text.replace(/%s/g, function () {
                return args.length ? args.shift() : '';
            });
        }
        function loadJoin() {
            ajaxGet(S.API + 'service/ad_status', {}, function (d) {
                if (!d) {
                    return;
                }
                let text;
                if (!d.msktutil) {
                    text = '<i class="fa fa-exclamation-triangle text-warning"></i> ' + S.esc(T.noMsktutil);
                } else if (d.joined) {
                    const st = d.state || {};
                    text = '<i class="fa fa-check-circle text-success"></i> ' + S.esc(fmt(T.joined, st.computer || '', st.realm || '',
                        st.joined || '', st.rotated || ''));
                } else if (!(d.names || []).length) {
                    text = '<i class="fa fa-exclamation-triangle text-warning"></i> ' + S.esc(T.noNames);
                } else {
                    text = '<i class="fa fa-info-circle"></i> ' + S.esc(fmt(T.notJoined, d.computer || '',
                        $.map(d.names, function (n) { return 'HTTP/' + n; }).join(', ')));
                }
                $('#sacl_join_status').html(text);
            });
        }
        function credentials(title, help, button, done) {
            const $body = $('<div/>').append(
                $('<p class="text-muted"/>').text(help),
                $('<label/>').text(T.joinUser), $('<input type="text" class="form-control" autocomplete="off" id="sacl_join_user"/>'),
                $('<br/>'),
                $('<label/>').text(T.joinPassword), $('<input type="password" class="form-control" autocomplete="new-password" id="sacl_join_pw"/>'));
            BootstrapDialog.show({
                title: title,
                message: $body,
                buttons: [{label: T.cancel, action: function (dlg) { dlg.close(); }},
                    {label: button, cssClass: 'btn-primary', action: function (dlg) {
                        const user = $('#sacl_join_user').val(), pw = $('#sacl_join_pw').val();
                        $('#sacl_join_pw').val('');
                        dlg.close();
                        done(user, pw);
                    }}]
            });
        }
        function runJoin(endpoint, user, pw) {
            $('#sacl_join_result').html('<i class="fa fa-spinner fa-pulse"></i>');
            ajaxCall(S.API + 'service/' + endpoint, {user: user, password: pw}, function (res) {
                $('#sacl_join_result').html(stepsHtml(res));
                loadJoin();
                loadKeytab();
                S.loadPending(true);
            });
        }
        $('#sacl_join').click(function () {
            saveAll().done(function () {
                credentials(T.joinTitle, T.joinHelp, T.joinRun, function (user, pw) {
                    runJoin('ad_join', user, pw);
                });
            });
        });
        $('#sacl_leave').click(function () {
            credentials(T.leaveTitle, T.leaveHelp, T.leaveRun, function (user, pw) {
                runJoin('ad_leave', user, pw);
            });
        });

        $('#sacl_kt_upload').click(function () {
            const file = $('#sacl_kt_file')[0].files[0];
            if (!file) {
                S.alert(T.ktChoose);
                return;
            }
            const reader = new FileReader();
            reader.onload = function () {
                let bin = '';
                new Uint8Array(reader.result).forEach(function (b) {
                    bin += String.fromCharCode(b);
                });
                ajaxCall(S.API + 'service/keytab_upload', {keytab: btoa(bin)}, function (res) {
                    $('#sacl_kt_file').val('');
                    S.alert(res && res.status === 'ok' ? T.ktUploaded : ((res && res.message) || T.failed));
                    loadKeytab();
                    S.loadPending(true);
                });
            };
            reader.readAsArrayBuffer(file);
        });
        $('#sacl_kt_test').click(function () {
            // the test uses the saved settings: save the forms first
            saveAll().done(function () {
                $('#sacl_kt_result').html('<i class="fa fa-spinner fa-pulse"></i>');
                ajaxCall(S.API + 'service/kerberos_test', {user: $('#sacl_kt_user').val(), group: $('#sacl_kt_group').val()},
                    function (res) {
                        let html = '';
                        $.each((res && res.steps) || [], function (i, st) {
                            html += '<div class="sacl-check"><i class="fa ' + (st.ok ? 'fa-check-circle text-success'
                                : 'fa-times-circle text-danger') + '"></i> ' + S.esc(st.text)
                                + (st.detail ? '<pre style="white-space: pre-wrap;">' + S.esc(st.detail) + '</pre>' : '') + '</div>';
                        });
                        $('#sacl_kt_result').html(html || S.esc((res && res.message) || T.failed));
                    });
            });
        });

        /* Squid engine: os-squid values wanted by the plugin */
        function loadOsquid() {
            ajaxGet(S.API + 'service/osquid', {}, function (data, status) {
                if (status !== 'success' || !data || !$.isArray(data.rows)) {
                    $('#sacl_osquid_state').attr('class', 'alert alert-warning').text(T.osError);
                    $('#sacl_osquid tbody').html('');
                    return;
                }
                $('#sacl_osquid_state').attr('class', 'alert ' + (data.ok ? 'alert-success' : 'alert-warning'))
                    .text(data.ok ? T.osOk : T.osDiff);
                let html = '';
                $.each(data.rows, function (i, r) {
                    const same = String(r.current) === String(r.wanted);
                    html += '<tr' + (same ? '' : ' class="warning"') + '><td>' + S.esc(r.label || r.field) + '<br/><small class="text-muted">'
                        + S.esc(r.field) + '</small></td><td><code>' + S.esc(r.current === '' ? T.empty : r.current)
                        + '</code></td><td><code>' + S.esc(r.wanted === '' ? T.empty : r.wanted) + '</code></td><td>'
                        + (same ? '<i class="fa fa-check text-success"></i>' : '<i class="fa fa-exclamation-triangle text-warning"></i>')
                        + '</td></tr>';
                });
                $('#sacl_osquid tbody').html(html || S.emptyRow(4));
            });
        }

        /* backup */
        $('#sacl_export').click(function () {
            window.location.href = S.API + 'backup/export';
        });
        $('#sacl_import').click(function () {
            const file = $('#sacl_import_file')[0].files[0];
            if (!file) {
                S.alert(T.importChoose);
                return;
            }
            S.confirm(T.importTitle, T.importConfirm, function () {
                const reader = new FileReader();
                reader.onload = function () {
                    ajaxCall(S.API + 'backup/import', {data: reader.result, mode: 'replace'}, function (res) {
                        $('#sacl_import_file').val('');
                        if (!res || res.status !== 'ok') {
                            S.showApplyResult(res || {status: 'failed'});
                            return;
                        }
                        let counts = '';
                        $.each(res.counts || {}, function (k, v) {
                            counts += '<li>' + S.esc(k) + ': ' + S.esc(v) + '</li>';
                        });
                        $('#sacl_import_result').html('<div class="alert alert-success">' + S.esc(res.message || T.importDone)
                            + (counts ? '<ul>' + counts + '</ul>' : '') + '</div>');
                        loadForms();
                        S.loadPending(true);
                    });
                };
                reader.readAsText(file);
            }, BootstrapDialog.TYPE_DANGER);
        });

        /* generated configuration */
        function loadGenerated() {
            ajaxGet(S.API + 'service/show', {}, function (data) {
                data = data || {};
                $('#generated_file').text(S.plain(data.file || ''));
                $('#generated_content').text(S.plain(data.content) || T.empty);
                let html = '';
                $.each(data.lists || [], function (i, f) {
                    html += '<details><summary><code>' + S.esc(f.file) + '</code> (' + S.esc(f.entries) + ' ' + S.esc(T.entries)
                        + ')</summary><pre>' + S.esc(f.content) + '</pre></details>';
                });
                $('#generated_lists').html(html);
            });
        }
        $(document).on('proxypolicies-applied', function () {
            loadGenerated();
            loadOsquid();
        });

        loadForms();
        S.onTab('#ad', function () {
            loadKeytab();
            loadJoin();
        });
        S.onTab('#squid', loadOsquid);
        S.onTab('#generated', loadGenerated);
    });
</script>

<ul class="nav nav-tabs sacl-tabs" data-tabs="tabs">
    <li class="active"><a data-toggle="tab" href="#general">{{ lang._('General') }}</a></li>
    <li><a data-toggle="tab" href="#blockpage">{{ lang._('Block page') }}</a></li>
    <li><a data-toggle="tab" href="#ad">{{ lang._('Active Directory') }}</a></li>
    <li><a data-toggle="tab" href="#squid">{{ lang._('Squid engine') }}</a></li>
    <li><a data-toggle="tab" href="#backup">{{ lang._('Backup') }}</a></li>
    <li><a data-toggle="tab" href="#generated">{{ lang._('Generated configuration') }}</a></li>
</ul>
<div class="tab-content content-box sacl-settings">
    <div id="general" class="tab-pane fade in active">
        {{ partial('layout_partials/base_form', ['fields': generalForm, 'id': 'frm_general']) }}
        <div id="sacl_ca_holder"></div>
        <button id="sacl_create_ca" type="button" class="btn btn-default btn-xs" style="display: none; margin-top: 4px;"><i class="fa fa-certificate"></i> {{ lang._('Create a CA') }}</button>
        <div class="sacl-pad"><button type="button" class="btn btn-primary sacl-save"><i class="fa fa-save"></i> {{ lang._('Save') }}</button></div>
    </div>
    <div id="blockpage" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': blockForm, 'id': 'frm_general-block']) }}
        <div class="sacl-pad"><button type="button" class="btn btn-primary sacl-save"><i class="fa fa-save"></i> {{ lang._('Save') }}</button></div>
    </div>
    <div id="ad" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': adForm, 'id': 'frm_general-ad']) }}
        <div class="sacl-pad">
            <button type="button" class="btn btn-primary sacl-save"><i class="fa fa-save"></i> {{ lang._('Save') }}</button>
            <hr/>
            <h3>{{ lang._('Join the domain (computer account)') }}</h3>
            <p class="text-muted">{{ lang._('Recommended: the firewall joins Active Directory as a computer account (like a Windows member) and creates its own keytab with the service names of the explicit proxy. Nothing to prepare on a domain controller. Save the settings above first.') }}</p>
            <p id="sacl_join_status"></p>
            <div class="sacl-bar">
                <button class="btn btn-primary" id="sacl_join" type="button"><i class="fa fa-sign-in"></i> {{ lang._('Join the domain') }}</button>
                <button class="btn btn-default" id="sacl_leave" type="button"><i class="fa fa-sign-out"></i> {{ lang._('Leave the domain') }}</button>
            </div>
            <div id="sacl_join_result"></div>
            <hr/>
            <h3>{{ lang._('Or: keytab of a service account') }}</h3>
            <p class="text-muted">{{ lang._('The keytab (created on a domain controller with ktpass, see the setup guide) lets Squid check the Kerberos tickets of the users and read their groups, without any password. It is stored on the firewall only (not in config.xml or its backups): upload it again after a reinstall.') }}</p>
            <p id="sacl_kt_status"></p>
            <div class="sacl-bar">
                <input type="file" id="sacl_kt_file" class="form-control" accept=".keytab,application/octet-stream"/>
                <button class="btn btn-default" id="sacl_kt_upload" type="button"><i class="fa fa-upload"></i> {{ lang._('Upload') }}</button>
            </div>
            <div class="sacl-bar">
                <input type="text" id="sacl_kt_user" class="form-control" placeholder="{{ lang._('User (optional)') }}"/>
                <input type="text" id="sacl_kt_group" class="form-control" placeholder="{{ lang._('Group (optional)') }}"/>
                <button class="btn btn-default" id="sacl_kt_test" type="button"><i class="fa fa-stethoscope"></i> {{ lang._('Test') }}</button>
            </div>
            <p class="text-muted"><small>{{ lang._('Test = ticket of the service, keytab key version compared with Active Directory, and (with a user and a group) the group membership. Uses the saved settings.') }}</small></p>
            <div id="sacl_kt_result"></div>
        </div>
    </div>
    <div id="squid" class="tab-pane fade in">
        <div class="sacl-pad">
            <p>{{ lang._('The plugin drives the Squid service: on Apply it sets the Squid settings below to the values it needs (Squid enabled, transparent proxy, SSL inspection off, certificate authority, proxy interfaces). There is nothing to set by hand in the original Squid pages.') }}</p>
            <div id="sacl_osquid_state" class="alert alert-info"><i class="fa fa-spinner fa-pulse"></i></div>
            <div class="sacl-table">
                <table id="sacl_osquid" class="table table-condensed">
                    <thead><tr><th>{{ lang._('Setting') }}</th><th>{{ lang._('Current') }}</th><th>{{ lang._('Wanted by the plugin') }}</th><th></th></tr></thead>
                    <tbody></tbody>
                </table>
            </div>
            <hr/>
            <p><a href="/ui/proxy" class="btn btn-default"><i class="fa fa-external-link"></i> {{ lang._('Advanced Squid settings (original pages)') }}</a></p>
            <div class="alert alert-warning">
                <i class="fa fa-exclamation-triangle"></i>
                {{ lang._('For experts only: the settings listed above are overwritten by the next Apply, and other changes there (ACL, SSL inspection, forward interfaces) can conflict with the policies of this plugin. Other settings (cache, logging, ICAP, parent proxy) can be changed there safely.') }}
            </div>
        </div>
    </div>
    <div id="backup" class="tab-pane fade in">
        <div class="sacl-pad">
            <h4>{{ lang._('Export') }}</h4>
            <p class="text-muted">{{ lang._('Download all the settings of the plugin (networks, rules, objects, settings) as a JSON file. The keytab is never exported.') }}</p>
            <button id="sacl_export" type="button" class="btn btn-default"><i class="fa fa-download"></i> {{ lang._('Export') }}</button>
            <hr/>
            <h4>{{ lang._('Import') }}</h4>
            <p class="text-muted">{{ lang._('Replace the settings of the plugin by a file exported before (also from another firewall). Interfaces, certificate authorities, aliases and DHCP hosts are referenced by name or ID: check them after an import from another firewall.') }}</p>
            <div class="sacl-bar">
                <input type="file" id="sacl_import_file" class="form-control" accept=".json,application/json"/>
                <button id="sacl_import" type="button" class="btn btn-danger"><i class="fa fa-upload"></i> {{ lang._('Import') }}</button>
            </div>
            <div id="sacl_import_result"></div>
        </div>
    </div>
    <div id="generated" class="tab-pane fade in">
        <div class="sacl-pad">
            <h3>{{ lang._('Generated Squid configuration') }}</h3>
            <p class="text-muted">{{ lang._('Read-only. Written on Apply after a "squid -k parse" check; if Squid refuses it, the previous configuration is kept.') }}</p>
            <p><code id="generated_file"></code></p>
            <pre id="generated_content" style="white-space: pre-wrap;"></pre>
            <div id="generated_lists"></div>
        </div>
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
