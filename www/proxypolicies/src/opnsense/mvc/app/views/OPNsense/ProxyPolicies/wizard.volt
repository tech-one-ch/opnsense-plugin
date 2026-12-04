{# Proxy Policies: setup wizard (one network, its policy and rules; POST wizard/apply) #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<style>
    .sacl-steps { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 15px; padding: 0; list-style: none; }
    .sacl-steps li { padding: 4px 10px; border-radius: 12px; background: rgba(128, 128, 128, 0.15); }
    .sacl-steps li.active { background: #337ab7; color: #fff; }
    .sacl-choice { display: block; border: 1px solid rgba(128, 128, 128, 0.35); border-radius: 4px; padding: 8px 10px; margin-bottom: 6px; font-weight: normal; cursor: pointer; }
    .sacl-choice input { margin-right: 6px; }
    .sacl-choice small { display: block; margin-left: 20px; color: #777; }
    .sacl-checklist { max-height: 260px; overflow-y: auto; border: 1px solid rgba(128, 128, 128, 0.25); padding: 6px 10px; border-radius: 4px; }
    .sacl-checklist label { display: block; font-weight: normal; }
    .sacl-wizard-nav { margin-top: 15px; display: flex; gap: 6px; flex-wrap: wrap; }
</style>

<script>
    Object.assign(window.SACL_T, {
        used: '{{ lang._('already uses the proxy')|escape_js }}',
        chooseIf: '{{ lang._('Choose the network.')|escape_js }}',
        noLists: '{{ lang._('No domain list yet: create one on the Objects page, or choose categories.')|escape_js }}',
        noCategories: '{{ lang._('The catalog is empty or not available.')|escape_js }}',
        emptyAllow: '{{ lang._('No list and no category selected: this network will refuse every site. Continue?')|escape_js }}',
        ifAddress: '{{ lang._('Address of the interface')|escape_js }}',
        sumNetwork: '{{ lang._('Network')|escape_js }}',
        sumMode: '{{ lang._('Proxy mode')|escape_js }}',
        sumPolicy: '{{ lang._('Policy')|escape_js }}',
        sumLists: '{{ lang._('Domain lists')|escape_js }}',
        sumCategories: '{{ lang._('Categories')|escape_js }}',
        sumAuth: '{{ lang._('Authentication')|escape_js }}',
        sumAddress: '{{ lang._('Explicit proxy address')|escape_js }}',
        sumWpad: '{{ lang._('WPAD')|escape_js }}',
        created: '{{ lang._('Created. Press Apply to put it into service.')|escape_js }}',
        policies: {
            whitelist: '{{ lang._('Allow only the selected sites')|escape_js }}',
            blacklist: '{{ lang._('Block the selected sites, allow the rest')|escape_js }}',
            learn: '{{ lang._('Learning mode: allow everything and record the names')|escape_js }}'
        },
        modes: {
            transparent: '{{ lang._('Transparent only')|escape_js }}',
            explicit: '{{ lang._('Explicit only')|escape_js }}',
            both: '{{ lang._('Transparent and explicit')|escape_js }}'
        },
        auths: {
            none: '{{ lang._('None (rules by address only)')|escape_js }}',
            kerberos: '{{ lang._('Active Directory (Kerberos single sign-on)')|escape_js }}'
        }
    });

    $(function () {
        const S = ProxyPolicies, T = S.T;
        const STEPS = 4;
        let step = 1, ifNames = {}, listNames = {}, catNames = {}, addrNames = {};

        /* choices */
        ajaxGet(S.API + 'settings/get_network', {}, function (data) {
            const opts = (data && data.network && data.network.interface) || {};
            ajaxGet(S.API + 'settings/search_network', {rowCount: -1}, function (nets) {
                const used = {};
                $.each((nets && nets.rows) || [], function (i, r) {
                    used[r.interface] = true;
                });
                const $sel = $('#wiz_if').empty().append($('<option/>').val('').text('-'));
                $.each(opts, function (key, o) {
                    ifNames[key] = o.value;
                    $sel.append($('<option/>').val(key).text(S.plain(o.value) + (used[key] ? ' (' + T.used + ')' : '')).prop('disabled', !!used[key]));
                });
            });
        });
        ajaxGet(S.API + 'settings/search_domain_list', {rowCount: -1}, function (data) {
            const rows = (data && data.rows) || [];
            let html = '';
            $.each(rows, function (i, r) {
                listNames[r.uuid] = r.name;
                html += '<label><input type="checkbox" class="wiz-list" value="' + S.esc(r.uuid) + '"> ' + S.esc(r.name)
                    + (r.description ? ' <small class="text-muted">' + S.esc(r.description) + '</small>' : '') + '</label>';
            });
            $('#wiz_lists').html(html || '<span class="text-muted">' + S.esc(T.noLists) + '</span>');
        });
        ajaxGet(S.API + 'categories/list', {}, function (data) {
            const rows = (data && data.rows) || [];
            let html = '';
            $.each(rows, function (i, r) {
                if (r.kind && r.kind !== 'block') {
                    return; // built-in allow lists: from the catalog of the Objects page
                }
                catNames[r.id] = r.name;
                html += '<label><input type="checkbox" class="wiz-cat" value="' + S.esc(r.id) + '"' + (r.installed ? ' disabled' : '') + '> '
                    + S.esc(r.name) + (r.description ? ' <small class="text-muted">' + S.esc(r.description) + '</small>' : '') + '</label>';
            });
            $('#wiz_cats').html(html || '<span class="text-muted">' + S.esc(T.noCategories) + '</span>');
        });
        ajaxGet(S.API + 'settings/search_address', {rowCount: -1}, function (data) {
            const $sel = $('#wiz_address');
            $.each((data && data.rows) || [], function (i, r) {
                addrNames[r.uuid] = r.name;
                $sel.append($('<option/>').val(r.uuid).text(S.plain(r.name) + (r.fqdn ? ' (' + S.plain(r.fqdn) + ')' : '')));
            });
        });

        function values() {
            return {
                'interface': $('#wiz_if').val(),
                mode: $('input[name="wiz_mode"]:checked').val(),
                policy: $('input[name="wiz_policy"]:checked').val(),
                lists: $('.wiz-list:checked').map(function () { return this.value; }).get().join(','),
                categories: $('.wiz-cat:checked').map(function () { return this.value; }).get().join(','),
                auth: $('input[name="wiz_auth"]:checked').val(),
                address: $('#wiz_address').val(),
                wpad: $('#wiz_wpad').is(':checked') ? '1' : '0'
            };
        }

        function names(csv, dict) {
            return csv ? csv.split(',').map(function (k) { return dict[k] || k; }).join(', ') : '-';
        }

        function summary() {
            const v = values();
            const explicit = v.mode !== 'transparent';
            const rows = [
                [T.sumNetwork, ifNames[v['interface']] || v['interface']],
                [T.sumMode, T.modes[v.mode]],
                [T.sumPolicy, T.policies[v.policy]],
                [T.sumLists, names(v.lists, listNames)],
                [T.sumCategories, names(v.categories, catNames)]
            ];
            if (explicit) {
                rows.push([T.sumAuth, T.auths[v.auth]]);
                rows.push([T.sumAddress, v.address ? addrNames[v.address] : T.ifAddress]);
                rows.push([T.sumWpad, v.wpad === '1' ? T.yes : T.none]);
            }
            $('#wiz_summary tbody').html(rows.map(function (r) {
                return '<tr><th style="width: 35%;">' + S.esc(r[0]) + '</th><td>' + S.esc(r[1]) + '</td></tr>';
            }).join(''));
        }

        function show(n) {
            step = n;
            $('.wiz-step').hide();
            $('#wiz_step' + n).show();
            $('.sacl-steps li').removeClass('active').eq(n - 1).addClass('active');
            $('#wiz_back').toggle(n > 1);
            $('#wiz_next').toggle(n < STEPS);
            $('#wiz_create').toggle(n === STEPS);
            const explicit = $('input[name="wiz_mode"]:checked').val() !== 'transparent';
            $('#wiz_explicit').toggle(explicit);
            $('#wiz_transparent_only').toggle(!explicit);
            if (n === STEPS) {
                summary();
            }
        }

        $('#wiz_next').click(function () {
            const v = values();
            if (step === 1 && !v['interface']) {
                S.alert(T.chooseIf);
                return;
            }
            if (step === 2 && v.policy === 'whitelist' && !v.lists && !v.categories) {
                S.confirm(T.sumPolicy, T.emptyAllow, function () {
                    show(step + 1);
                });
                return;
            }
            show(step + 1);
        });
        $('#wiz_back').click(function () {
            show(step - 1);
        });
        $('input[name="wiz_policy"]').on('change', function () {
            $('#wiz_lists_help').text($(this).val() === 'blacklist' ? $('#wiz_lists_help').data('deny') : $('#wiz_lists_help').data('allow'));
        });

        $('#wiz_create').click(function () {
            const $b = $(this).prop('disabled', true);
            ajaxCall(S.API + 'wizard/apply', values(), function (res) {
                $b.prop('disabled', false);
                if (!res || res.status !== 'ok') {
                    S.showApplyResult(res || {status: 'failed'});
                    return;
                }
                $('.wiz-step, #wiz_nav').hide();
                $('#wiz_done_msg').text(S.plain(res.message) || T.created);
                $('#wiz_done').show();
                S.loadPending(true);
            });
        });
        $('#wiz_apply_now').click(function () {
            $('#reconfigureAct').click();
        });
        $(document).on('proxypolicies-applied', function (e, data) {
            if (data && data.status === 'ok') {
                $('#wiz_apply_now').prop('disabled', true);
            }
        });
        show(1);
    });
</script>

<div class="content-box">
    <div class="sacl-pad">
        <ol class="sacl-steps">
            <li class="active">1. {{ lang._('Network') }}</li>
            <li>2. {{ lang._('Policy') }}</li>
            <li>3. {{ lang._('Users and proxy address') }}</li>
            <li>4. {{ lang._('Summary') }}</li>
        </ol>

        <div id="wiz_step1" class="wiz-step">
            <h3>{{ lang._('Which network, and how do its clients reach the proxy?') }}</h3>
            <div class="form-group">
                <label for="wiz_if">{{ lang._('Interface') }}</label>
                <select id="wiz_if" class="form-control" style="max-width: 30em;"></select>
                <p class="text-muted"><small>{{ lang._('Network (interface with a static IPv4 address) whose clients use the proxy.') }}</small></p>
            </div>
            <label class="sacl-choice"><input type="radio" name="wiz_mode" value="transparent">{{ lang._('Transparent only') }}
                <small>{{ lang._('Web traffic (ports 80/443) is redirected to the proxy: nothing to set on the clients. Users cannot be identified (no Active Directory).') }}</small></label>
            <label class="sacl-choice"><input type="radio" name="wiz_mode" value="explicit" checked>{{ lang._('Explicit only') }}
                <small>{{ lang._('Clients use the proxy address (set by hand, by group policy, or found automatically with WPAD). Needed for Active Directory single sign-on.') }}</small></label>
            <label class="sacl-choice"><input type="radio" name="wiz_mode" value="both">{{ lang._('Transparent and explicit') }}
                <small>{{ lang._('Configured clients use the explicit proxy, the others are redirected.') }}</small></label>
        </div>

        <div id="wiz_step2" class="wiz-step" style="display: none;">
            <h3>{{ lang._('What may the clients of this network reach?') }}</h3>
            <label class="sacl-choice"><input type="radio" name="wiz_policy" value="whitelist" checked>{{ lang._('Allow only the selected sites') }}
                <small>{{ lang._('Default action "Deny" and one Allow rule with the lists below (recommended for servers and controlled devices).') }}</small></label>
            <label class="sacl-choice"><input type="radio" name="wiz_policy" value="blacklist">{{ lang._('Block the selected sites, allow the rest') }}
                <small>{{ lang._('Default action "Allow" and one Deny rule with the lists and categories below (typical for users).') }}</small></label>
            <label class="sacl-choice"><input type="radio" name="wiz_policy" value="learn">{{ lang._('Learning mode: allow everything and record the names') }}
                <small>{{ lang._('Default action "Allow and log (learning mode)": after a few days, the Log page lists the names seen; add them to a domain list and switch to "Allow only the selected sites".') }}</small></label>
            <div class="row" style="margin-top: 10px;">
                <div class="col-md-6">
                    <h4>{{ lang._('Domain lists') }}</h4>
                    <p class="text-muted"><small id="wiz_lists_help" data-allow="{{ lang._('Sites to allow.') }}" data-deny="{{ lang._('Sites to block.') }}">{{ lang._('Sites to allow.') }}</small></p>
                    <div id="wiz_lists" class="sacl-checklist"><i class="fa fa-spinner fa-pulse"></i></div>
                </div>
                <div class="col-md-6">
                    <h4>{{ lang._('Categories (catalog)') }}</h4>
                    <p class="text-muted"><small>{{ lang._('Ready-made lists downloaded from the Internet; a domain list is created for each one.') }}</small></p>
                    <div id="wiz_cats" class="sacl-checklist"><i class="fa fa-spinner fa-pulse"></i></div>
                </div>
            </div>
        </div>

        <div id="wiz_step3" class="wiz-step" style="display: none;">
            <h3>{{ lang._('Users and proxy address') }}</h3>
            <p id="wiz_transparent_only" class="text-muted">{{ lang._('Transparent only: nothing to choose here (no authentication, no proxy address).') }}</p>
            <div id="wiz_explicit">
                <h4>{{ lang._('Authentication') }}</h4>
                <label class="sacl-choice"><input type="radio" name="wiz_auth" value="none" checked>{{ lang._('None (rules by address only)') }}</label>
                <label class="sacl-choice"><input type="radio" name="wiz_auth" value="kerberos">{{ lang._('Active Directory (Kerberos single sign-on)') }}
                    <small>{{ lang._('Every explicit client must authenticate with its Windows session (no password asked); rules can then use AD groups. Needs the realm and the keytab (Settings > Active Directory) and a proxy used by its DNS name (shared address below).') }}</small></label>
                <h4>{{ lang._('Explicit proxy address') }}</h4>
                <select id="wiz_address" class="form-control" style="max-width: 30em;">
                    <option value="">{{ lang._('Address of the interface') }}</option>
                </select>
                <p class="text-muted"><small>{{ lang._('A shared address (Objects > Explicit proxy addresses) gives one proxy name to several networks, as Active Directory single sign-on needs.') }}</small></p>
                <div class="checkbox"><label><input type="checkbox" id="wiz_wpad"> {{ lang._('Publish the proxy with WPAD') }}</label></div>
                <p class="text-muted"><small>{{ lang._('Browsers set to "detect the proxy automatically" find the proxy alone (DHCP option 252 and the PAC file, port 80 of the firewall opened for wpad.dat only).') }}</small></p>
            </div>
        </div>

        <div id="wiz_step4" class="wiz-step" style="display: none;">
            <h3>{{ lang._('Summary') }}</h3>
            <table id="wiz_summary" class="table table-condensed"><tbody></tbody></table>
            <p class="text-muted">{{ lang._('Create adds the network, its rule and the domain lists of the categories. Nothing is used before Apply; everything can be changed afterwards in the Networks, Rules and Objects pages.') }}</p>
        </div>

        <div id="wiz_nav" class="sacl-wizard-nav">
            <button id="wiz_back" type="button" class="btn btn-default"><i class="fa fa-arrow-left"></i> {{ lang._('Back') }}</button>
            <button id="wiz_next" type="button" class="btn btn-primary">{{ lang._('Next') }} <i class="fa fa-arrow-right"></i></button>
            <button id="wiz_create" type="button" class="btn btn-success"><i class="fa fa-check"></i> {{ lang._('Create') }}</button>
        </div>

        <div id="wiz_done" style="display: none;">
            <div class="alert alert-success"><i class="fa fa-check-circle"></i> <span id="wiz_done_msg"></span></div>
            <p class="sacl-wizard-nav">
                <button id="wiz_apply_now" type="button" class="btn btn-primary"><i class="fa fa-play"></i> {{ lang._('Apply now') }}</button>
                <a class="btn btn-default" href="/ui/proxypolicies/">{{ lang._('Dashboard') }}</a>
                <a class="btn btn-default" href="/ui/proxypolicies/index/networks">{{ lang._('Networks') }}</a>
                <a class="btn btn-default" href="/ui/proxypolicies/index/rules">{{ lang._('Rules') }}</a>
            </p>
        </div>
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
