{# Proxy Policies: Networks (proxy mode and default action per interface) #}
{{ partial('OPNsense/ProxyPolicies/_head') }}

<script>
    $(function () {
        ProxyPolicies.grid('{{ formGridNetwork["table_id"] }}', 'network');
    });
</script>

<div class="content-box">
    <div class="alert alert-info" role="alert" style="margin: 10px;">
        {{ lang._('Choose the proxy mode and the default action of each network. The plugin creates the firewall rules (redirects for transparent, access to the explicit port) and the PAC entries. Do not add your own redirect rules for these networks.') }}
        <br/><a href="/ui/proxypolicies/index/wizard"><i class="fa fa-magic"></i> {{ lang._('Start the setup wizard') }}</a>
    </div>
    <div class="sacl-table">
        {{ partial('layout_partials/base_bootgrid_table', formGridNetwork) }}
    </div>
</div>

{{ partial('OPNsense/ProxyPolicies/_apply') }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogNetwork, 'id': formGridNetwork['edit_dialog_id'], 'label': lang._('Edit network')]) }}
