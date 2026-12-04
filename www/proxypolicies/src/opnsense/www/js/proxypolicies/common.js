/*
 * Proxy Policies (proxypolicies): helpers shared by every page of the plugin (served at /ui/js/proxypolicies/common.js).
 * Translated strings come from window.SACL_T, written by the volt pages (views/OPNsense/ProxyPolicies/_head.volt and
 * each page) with lang._() so the French dictionary of the plugin applies.
 */
/* global $, ajaxGet, ajaxCall, saveFormToEndpoint, BootstrapDialog */
window.ProxyPolicies = (function () {
    'use strict';
    const T = window.SACL_T = window.SACL_T || {};
    const API = '/api/proxypolicies/';

    // OPNsense already escapes the strings of every API answer (htmlspecialchars, ENT_NOQUOTES: & < >). plain() undoes
    // it so that a value is escaped exactly once (esc) or shown as text (.text(plain(x))), never shown as "&lt;".
    function plain(text) {
        return String(text === undefined || text === null ? '' : text)
            .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    }

    // escape for HTML text AND attribute values (log values come from clients: never trust them)
    function esc(text) {
        return plain(text).replace(/[&<>"'`]/g, function (c) {
            return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;'}[c];
        });
    }

    function tr(key, fallback) {
        return T[key] !== undefined ? T[key] : (fallback !== undefined ? fallback : key);
    }

    /* decision label; text = optional label instead of the default one */
    function badge(v, text) {
        const map = {
            allow: ['label-success', tr('allow')], deny: ['label-danger', tr('deny')], learn: ['label-info', tr('learn')],
            direct: ['label-default', tr('direct')], none: ['label-default', tr('noneVerdict')]
        };
        const b = map[v] || ['label-default', v];
        return '<span class="label ' + b[0] + '">' + esc(text !== undefined ? text : b[1]) + '</span>';
    }

    /* replace %s placeholders in order */
    function fmt(text) {
        const args = Array.prototype.slice.call(arguments, 1);
        let i = 0;
        return String(text).replace(/%s/g, function () {
            return i < args.length ? args[i++] : '';
        });
    }

    function bytes(n) {
        n = Number(n) || 0;
        const u = ['B', 'KB', 'MB', 'GB', 'TB'];
        let i = 0;
        while (n >= 1024 && i < u.length - 1) {
            n /= 1024;
            i++;
        }
        return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i];
    }

    /* seconds -> "1 h 05 min" / "3 min 10 s" */
    function duration(sec) {
        sec = Math.max(0, Math.round(Number(sec) || 0));
        const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
        if (d > 0) {
            return d + ' ' + tr('unitDay', 'd') + ' ' + h + ' h';
        }
        if (h > 0) {
            return h + ' h ' + (m < 10 ? '0' : '') + m + ' min';
        }
        return m > 0 ? m + ' min ' + s + ' s' : s + ' s';
    }

    /* epoch (s) or already formatted text -> local date/time text */
    function when(v) {
        if (v === undefined || v === null || v === '') {
            return '';
        }
        if (/^\d{9,}$/.test(String(v))) {
            return new Date(Number(v) * 1000).toLocaleString();
        }
        return String(v);
    }

    function emptyRow(cols, text) {
        return '<tr><td colspan="' + cols + '" class="text-muted">' + esc(text || tr('noEntries')) + '</td></tr>';
    }

    function showApplyResult(data) {
        if (data && (data.status === 'ok' || data.result === 'saved')) {
            return;
        }
        const msg = (data && data.message) ? data.message
            : ((data && data.errors) ? [].concat(data.errors).join('\n') : JSON.stringify(data, null, 2));
        BootstrapDialog.show({
            type: BootstrapDialog.TYPE_DANGER,
            title: tr('failed'),
            message: $('<pre style="white-space: pre-wrap;"/>').text(plain(msg)),
            buttons: [{label: tr('ok'), action: function (dlg) { dlg.close(); }}]
        });
    }

    // dialog messages may contain values from the log (client text): strings are always shown as text, never HTML
    function asText(message) {
        return typeof message === 'string' ? $('<div style="white-space: pre-wrap;"/>').text(plain(message)) : message;
    }

    function alert(text) {
        BootstrapDialog.alert({message: asText(text)});
    }

    function confirm(title, message, cb, type) {
        BootstrapDialog.confirm({
            title: title,
            message: asText(message),
            type: type || BootstrapDialog.TYPE_WARNING,
            btnCancelLabel: tr('cancel'),
            btnOKLabel: tr('ok'),
            callback: function (yes) {
                if (yes) {
                    cb();
                }
            }
        });
    }

    /* service/status: called ONCE per page load (memoized); force = refresh after a change or an Apply */
    let statusPromise = null;
    function status(force) {
        if (force || statusPromise === null) {
            const df = $.Deferred();
            ajaxGet(API + 'service/status', {}, function (data) {
                df.resolve(data || {});
            });
            statusPromise = df.promise();
            statusPromise.done(function (data) {
                $('#sacl_pending').toggle(!!data.pending);
                $(document).trigger('proxypolicies-status', [data]);
            });
        }
        return statusPromise;
    }

    function loadPending(force) {
        return status(force);
    }

    /* after a save in a grid dialog, a toggle, a delete: refresh the pending banner (debounced) */
    let pendingTimer = null;
    function pendingSoon() {
        clearTimeout(pendingTimer);
        pendingTimer = setTimeout(function () {
            loadPending(true);
        }, 800);
    }
    $(document).on('settings-changed', pendingSoon);

    /* CRUD grid of the settings controller (same endpoints as 2.x) */
    function grid(tableId, item, extra) {
        const opts = $.extend(true, {
            search: API + 'settings/search_' + item,
            get: API + 'settings/get_' + item + '/',
            set: API + 'settings/set_' + item + '/',
            add: API + 'settings/add_' + item + '/',
            del: API + 'settings/del_' + item + '/',
            toggle: API + 'settings/toggle_' + item + '/'
        }, extra || {});
        return $('#' + tableId).UIBootgrid(opts);
    }

    function reloadGrid(tableId) {
        const $g = $('#' + tableId);
        if ($g.length) {
            $g.bootgrid('reload');
        }
    }

    /* add names to a domain list (log, learning mode, dashboard) */
    function addToList(hosts, done) {
        ajaxGet(API + 'settings/search_domain_list', {rowCount: -1}, function (data) {
            const lists = (data && data.rows) || [];
            if (!lists.length) {
                alert(tr('noList'));
                return;
            }
            const $sel = $('<select class="form-control"/>');
            $.each(lists, function (i, l) {
                $sel.append($('<option/>').val(l.uuid).text(plain(l.name)));
            });
            const $txt = $('<textarea class="form-control" rows="5"/>').val(hosts.join('\n'));
            const $body = $('<div/>').append($('<label/>').text(tr('addList')), $sel, $('<br/>'),
                $('<label/>').text(tr('addEntry')), $txt, $('<p class="text-muted"/>').text(tr('addWild')));
            BootstrapDialog.show({
                title: tr('addTitle'), message: $body,
                buttons: [{label: tr('cancel'), action: function (d) { d.close(); }}, {
                    label: tr('add'), cssClass: 'btn-primary', action: function (d) {
                        ajaxCall(API + 'settings/add_to_list', {list: $sel.val(), entries: $txt.val()}, function (res) {
                            d.close();
                            if (res && res.result === 'saved') {
                                alert(tr('added'));
                                $(document).trigger('proxypolicies-lists-changed');
                                loadPending(true);
                                if (done) {
                                    done(res);
                                }
                            } else {
                                showApplyResult({status: 'failed', message: (res && res.message) || JSON.stringify(res)});
                            }
                        });
                    }
                }]
            });
        });
    }

    /* temporary access (no Apply needed): who = IPv4 or user, target = * or a name */
    function tempAdd(who, target, minutes, comment, done) {
        ajaxCall(API + 'temp/add', {who: who, target: target, minutes: minutes, comment: comment || ''}, function (res) {
            if (res && res.status === 'ok') {
                if (done) {
                    done(res);
                }
            } else {
                showApplyResult({status: 'failed', message: (res && res.message) || JSON.stringify(res)});
            }
        });
    }

    /* "Allow 1 h" on a refused log line */
    function allowOneHour(who, host, done) {
        confirm(tr('tempTitle'), fmt(tr('tempConfirm'), host, who), function () {
            tempAdd(who, host, 60, tr('tempFromLog'), function () {
                alert(tr('tempAdded'));
                if (done) {
                    done();
                }
            });
        }, BootstrapDialog.TYPE_PRIMARY);
    }

    /* Apply button (partial _apply.volt): saveForms = function returning a deferred, run before the Apply */
    function initApply(saveForms) {
        $('#reconfigureAct').SimpleActionButton({
            onPreAction: function () {
                return saveForms ? saveForms() : $.Deferred().resolve();
            },
            onAction: function (data) {
                showApplyResult(data);
                loadPending(true);
                $(document).trigger('proxypolicies-applied', [data]);
            }
        });
    }

    /* tabs / pills: open the one named in the URL hash, keep the hash in sync */
    function initTabs() {
        const hash = window.location.hash;
        if (hash) {
            const $a = $('.sacl-tabs a[href="' + hash.replace(/[^#\w-]/g, '') + '"]');
            if ($a.length) {
                $a.tab('show');
            }
        }
        $('.sacl-tabs a').on('shown.bs.tab', function (e) {
            history.replaceState(null, null, e.target.hash);
        });
    }

    /* call fn when the tab (href) is shown, and now if it is already the active one */
    function onTab(href, fn) {
        let last = 0;
        const run = function () {
            // the tab shown from the URL hash can fire after this registration: run once
            const now = Date.now();
            if (now - last > 500) {
                last = now;
                fn();
            }
        };
        $('.sacl-tabs a[href="' + href + '"]').on('shown.bs.tab', run);
        if ($('.sacl-tabs li.active > a[href="' + href + '"]').length) {
            run();
        }
    }

    /* page of the plugin that fixes a check of service/status */
    const CHECK_PAGE = {
        enabled: '/ui/proxypolicies/index/settings#general', squid: '/ui/proxypolicies/index/settings#squid',
        transparent: '/ui/proxypolicies/index/settings#squid', sslbump: '/ui/proxypolicies/index/settings#squid',
        ca: '/ui/proxypolicies/index/settings#general', nobump: '/ui/proxypolicies/index/settings#squid', fwd_ifs: '/ui/proxypolicies/index/settings#squid',
        osquid: '/ui/proxypolicies/index/settings#squid',
        networks: '/ui/proxypolicies/index/networks', net_ip: '/ui/proxypolicies/index/networks', ipv6: '/ui/proxypolicies/index/networks',
        ad_realm: '/ui/proxypolicies/index/settings#ad', ad_keytab: '/ui/proxypolicies/index/settings#ad', ad_name: '/ui/proxypolicies/index/objects#obj_addresses'
    };
    function checkLink(c) {
        return c.link || CHECK_PAGE[c.id] || '';
    }
    function checkIcon(level) {
        return level === 'ok' ? 'fa-check-circle text-success'
            : (level === 'warning' ? 'fa-exclamation-triangle text-warning' : 'fa-times-circle text-danger');
    }

    $(function () {
        initTabs();
        status();
    });

    return {
        T: T, API: API, esc: esc, plain: plain, tr: tr, fmt: fmt, badge: badge, bytes: bytes, duration: duration, when: when,
        emptyRow: emptyRow, showApplyResult: showApplyResult, alert: alert, confirm: confirm, status: status,
        loadPending: loadPending, grid: grid, reloadGrid: reloadGrid, addToList: addToList, tempAdd: tempAdd,
        allowOneHour: allowOneHour, initApply: initApply, initTabs: initTabs, onTab: onTab, checkLink: checkLink,
        checkIcon: checkIcon
    };
})();
