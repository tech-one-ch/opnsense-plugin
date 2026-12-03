{# Proxy Policies: shared head of every page (styles, translated strings for common.js, pending banner) #}
<style>
    .sacl-pad { padding: 10px 15px; }
    .sacl-check { margin: 4px 0; }
    .sacl-check .fa { width: 1.4em; }
    .sacl-subnav { margin: 10px 15px 0 15px; }
    .sacl-bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 8px; }
    .sacl-bar .form-control { width: auto; max-width: 100%; }
    .sacl-bar label { margin: 0; font-weight: normal; }
    .sacl-table { overflow-x: auto; }
    .sacl-table table { margin-bottom: 8px; }
    .sacl-table td { word-break: break-word; }
    .sacl-muted { color: #777; }
    .sacl-dot { display: inline-block; width: 12px; height: 12px; border-radius: 50%; margin-right: 6px; vertical-align: middle; }
    .sacl-dot-ok { background: #5cb85c; }
    .sacl-dot-warning { background: #f0ad4e; }
    .sacl-dot-error { background: #d9534f; }
    .sacl-dot-off { background: #aaa; }
    .sacl-card { border: 1px solid rgba(128, 128, 128, 0.35); border-radius: 4px; padding: 10px 12px; margin-bottom: 12px; }
    .sacl-card h4 { margin: 0 0 8px 0; }
    .sacl-card dl { margin: 0; }
    .sacl-card dt { float: left; clear: left; width: 45%; font-weight: normal; color: #777; }
    .sacl-card dd { margin-left: 47%; word-break: break-word; }
    .sacl-num { font-size: 24px; font-weight: bold; line-height: 1.2; }
    .sacl-tile { text-align: center; padding: 8px; }
    #sacl_pending { margin: 0 0 10px 0; }
    @media (max-width: 767px) {
        .sacl-bar .form-control, .sacl-bar .btn { width: 100%; }
        .sacl-card dt { float: none; width: auto; }
        .sacl-card dd { margin-left: 0; }
    }
</style>
<script>
    window.SACL_T = {
        ok: '{{ lang._('OK')|escape_js }}',
        cancel: '{{ lang._('Cancel')|escape_js }}',
        add: '{{ lang._('Add')|escape_js }}',
        failed: '{{ lang._('Apply failed')|escape_js }}',
        none: '{{ lang._('none')|escape_js }}',
        yes: '{{ lang._('yes')|escape_js }}',
        noEntries: '{{ lang._('No entry.')|escape_js }}',
        allow: '{{ lang._('allowed')|escape_js }}',
        deny: '{{ lang._('refused')|escape_js }}',
        learn: '{{ lang._('learning')|escape_js }}',
        direct: '{{ lang._('direct (no proxy)')|escape_js }}',
        noneVerdict: '{{ lang._('not proxied')|escape_js }}',
        addTitle: '{{ lang._('Add to a domain list')|escape_js }}',
        addList: '{{ lang._('Domain list')|escape_js }}',
        addEntry: '{{ lang._('Entries (one per line)')|escape_js }}',
        addWild: '{{ lang._('Tip: a leading dot (.example.com) also covers the subdomains. Press Apply afterwards.')|escape_js }}',
        added: '{{ lang._('Added. Press Apply to use it.')|escape_js }}',
        noList: '{{ lang._('Create a domain list first (Objects page).')|escape_js }}',
        tempTitle: '{{ lang._('Temporary access')|escape_js }}',
        tempConfirm: '{{ lang._('Allow %s for %s during 1 hour? It works at once (no Apply) and ends by itself.')|escape_js }}',
        tempFromLog: '{{ lang._('From the log')|escape_js }}',
        tempAdded: '{{ lang._('Temporary access granted.')|escape_js }}',
        unitDay: '{{ lang._('d')|escape_js }}'
    };
</script>
<script src="{{ cache_safe('/ui/js/proxypolicies/common.js') }}"></script>
<div id="sacl_pending" class="alert alert-warning" style="display: none;">
    <i class="fa fa-exclamation-triangle"></i> {{ lang._('Changes are not applied yet: press Apply.') }}
</div>
