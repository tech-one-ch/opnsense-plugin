{# Proxy Policies: Apply button shown on every page. A page can define window.saclBeforeApply (returns a
   deferred) to save its forms first. #}
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/proxypolicies/service/reconfigure'}) }}
<script>
    $(function () {
        ProxyPolicies.initApply(window.saclBeforeApply);
    });
</script>
