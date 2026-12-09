<?php

/*
 * OIDC Login: settings API (api/oidclogin/settings/...).
 */

namespace OPNsense\OIDCLogin\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\OIDCLogin\Bindings;
use OPNsense\OIDCLogin\Client;
use OPNsense\OIDCLogin\Jwt;
use OPNsense\OIDCLogin\L10n;
use OPNsense\OIDCLogin\OIDCException;
use OPNsense\OIDCLogin\Rules;
use OPNsense\OIDCLogin\Settings;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'oidclogin';
    protected static $internalModelClass = 'OPNsense\OIDCLogin\OIDCLogin';
    /* whoever configures a provider can log in as any local user: changes need full administrator rights */
    protected static $internalSaveRequiresAdmin = true;

    public function searchProviderAction()
    {
        $result = $this->searchBase('providers.provider', null, 'name');
        $servers = Settings::webguiServers();
        foreach ($result['rows'] ?? [] as $i => $row) {
            /* the grid fills rows with getValue(): the write-only secret must never leave the firewall */
            unset($result['rows'][$i]['client_secret'], $result['rows'][$i]['%client_secret']);
            $result['rows'][$i]['webgui'] = in_array(Settings::ID_PREFIX . $row['uuid'], $servers, true) ? '1' : '0';
        }
        return L10n::api($result);
    }

    public function getProviderAction($uuid = null)
    {
        return L10n::api($this->getBase('provider', 'providers.provider', $uuid));
    }

    public function addProviderAction()
    {
        return L10n::api($this->addBase('provider', 'providers.provider'));
    }

    public function setProviderAction($uuid)
    {
        $post = $this->request->getPost('provider');
        if (is_array($post) && isset($post['enabled']) && (string)$post['enabled'] === '0') {
            $this->assertNotLastServer((string)$uuid);
        }
        return L10n::api($this->setBase('provider', 'providers.provider', $uuid));
    }

    public function delProviderAction($uuid)
    {
        /* $uuid may be a batch (comma separated): the check covers all of them */
        $this->assertNotLastServer((string)$uuid);
        $uuids = array_map('trim', explode(',', (string)$uuid));
        $result = $this->delBase('providers.provider', $uuid);
        if (($result['result'] ?? '') === 'deleted') {
            Settings::removeWebguiServers($uuids);
            /* bindings of the deleted providers (a provider recreated with the same uuid must not inherit them) */
            $orphans = [];
            foreach ($this->getModel()->bindings->binding->iterateItems() as $buuid => $binding) {
                if (in_array((string)$binding->provider, $uuids, true)) {
                    $orphans[] = $buuid;
                }
            }
            if (!empty($orphans)) {
                $this->delBase('bindings.binding', implode(',', $orphans));
            }
        }
        return $result;
    }

    public function toggleProviderAction($uuid, $enabled = null)
    {
        /* only "0", "1" or nothing (the core compares loosely: "00" would disable without this check) */
        if ($enabled !== null && $enabled !== '0' && $enabled !== '1') {
            return ['result' => 'failed'];
        }
        $off = [];
        foreach (explode(',', (string)$uuid) as $one) {
            $provider = Settings::provider(trim($one));
            /* toggle (no value) of an enabled provider, or explicit disable */
            if ($provider !== null && ($enabled === '0' || ($enabled === null && $provider['enabled']))) {
                $off[] = trim($one);
            }
        }
        if (!empty($off)) {
            $this->assertNotLastServer(implode(',', $off));
        }
        return $this->toggleBase('providers.provider', $uuid, $enabled);
    }

    /**
     * Refuse to delete or disable a provider that is the only usable web GUI authentication server.
     */
    private function assertNotLastServer($uuid)
    {
        if (Settings::isLastWebguiServer($uuid)) {
            throw new \OPNsense\Base\UserException(
                L10n::t('This provider is the only login method of the web GUI (System > Settings > Administration, Authentication, Server). Select another one there first (e.g. Local Database), or nobody can log in.'),
                L10n::t('OIDC Login')
            );
        }
    }

    /* bindings local user <-> provider subject: list and delete only (recorded at login) */
    public function searchBindingAction()
    {
        $result = $this->searchBase('bindings.binding', null, 'username');
        $providers = Settings::providers();
        foreach ($result['rows'] ?? [] as $i => $row) {
            $result['rows'][$i]['provider'] = $providers[$row['provider']]['name'] ?? $row['provider'];
            /* ok, pending (local user not recorded yet) or orphan (the bound local user was deleted or replaced) */
            $result['rows'][$i]['state'] = Rules::bindingState($row['user_uuid'] ?? '', Bindings::userUuid($row['username']));
            unset($result['rows'][$i]['user_uuid']);
        }
        return $result;
    }

    public function getBindingAction($uuid = null)
    {
        $result = $this->getBase('binding', 'bindings.binding', $uuid);
        unset($result['binding']['user_uuid']);
        return $result;
    }

    /**
     * The local user of a binding saved by an administrator is the user that has this name now (never a value of
     * the request); empty when there is no such user yet (recorded at its first login).
     */
    private function bindingOverlay($uuid = null)
    {
        $post = $this->request->getPost('binding');
        $username = is_array($post) && isset($post['username']) && is_string($post['username']) ? $post['username'] : null;
        if ($username === null && $uuid !== null) {
            $node = $this->getModel()->getNodeByReference('bindings.binding.' . $uuid);
            $username = $node !== null ? (string)$node->username : '';
        }
        return ['user_uuid' => (string)Bindings::userUuid((string)$username)];
    }

    /* added by hand: an administrator binds a local user to a provider account in advance */
    public function addBindingAction()
    {
        return L10n::api($this->addBase('binding', 'bindings.binding',
            ['created' => gmdate('Y-m-d H:i:s') . ' UTC (admin)'] + $this->bindingOverlay()));
    }

    /* saving a binding again confirms it for the local user that has this name now (orphaned binding) */
    public function setBindingAction($uuid)
    {
        return L10n::api($this->setBase('binding', 'bindings.binding', $uuid, $this->bindingOverlay((string)$uuid)));
    }

    public function delBindingAction($uuid)
    {
        return $this->delBase('bindings.binding', $uuid);
    }

    /**
     * General status: callback URL for the host of this request, web GUI authentication servers.
     */
    public function statusAction()
    {
        $servers = Settings::webguiServers();
        return [
            'callback' => Settings::redirectUri($this->request->getHeader('Host')),
            'local_database' => in_array('Local Database', $servers, true),
            'servers' => $servers,
        ];
    }

    /**
     * Check a saved provider: discovery, keys, algorithms, callback URL. POST only.
     */
    public function testProviderAction($uuid)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $provider = Settings::provider((string)$uuid);
        if ($provider === null) {
            return ['status' => 'failed', 'message' => L10n::t('Save the provider first.')];
        }
        $client = new Client($provider);
        $warnings = [];
        try {
            $disc = $client->discovery(true);
            $keys = $client->jwks(true);
        } catch (OIDCException $e) {
            return ['status' => 'failed', 'message' => $e->getMessage()];
        }
        $algs = $disc['id_token_signing_alg_values_supported'] ?? [];
        $algs = is_array($algs) ? $algs : [];
        $usable = array_values(array_intersect($algs, Jwt::supportedAlgorithms()));
        if (!empty($algs) && empty($usable)) {
            $warnings[] = sprintf(L10n::t('No supported ID token signature algorithm (provider: %s).'), implode(', ', $algs));
        }
        if ($provider['client_secret'] === '') {
            $warnings[] = L10n::t('No client secret: the provider must accept a public client with PKCE.');
        }
        if (empty((new Client($provider))->allowedAlgorithms($disc))) {
            $warnings[] = L10n::t('No asymmetric ID token algorithm announced: choose the algorithm in the provider settings.');
        }
        if ($provider['allow_http']) {
            $warnings[] = L10n::t('Plain HTTP is allowed: the tokens and the client secret cross the network unprotected (tests only).');
        }
        $admin = Settings::adminGroups(array_merge($provider['sync_groups'], $provider['default_groups']));
        if (!empty($admin)) {
            $warnings[] = sprintf(L10n::t('Groups given by this provider have every privilege (%s): the provider decides who is an administrator of this firewall.'), implode(', ', $admin));
        }
        /* settings that weaken the mapping of provider accounts to local users */
        if (!$provider['bind_subject']) {
            $warnings[] = L10n::t('Users are not bound to their provider account: an account renamed at the provider can log in as another local user.');
        }
        if ($provider['trust_email']) {
            $warnings[] = L10n::t('Unverified e-mail addresses are trusted: only if users cannot change the user name claim at the provider.');
        }
        if ($provider['allow_root']) {
            $warnings[] = L10n::t('System accounts (root) can log in with this provider.');
        }
        if ($provider['create_users'] && empty($provider['required_groups'])) {
            $warnings[] = L10n::t('Users are created without required groups: every account of the accepted e-mail domains gets a local user.');
        }
        if (!Settings::allowedForWebgui($provider)) {
            $warnings[] = L10n::t('Not selected as authentication server in System > Settings > Administration: the login page does not show it yet.');
        }
        if ($provider['userinfo'] && empty($disc['userinfo_endpoint'])) {
            $warnings[] = L10n::t('The provider has no UserInfo endpoint.');
        }
        return [
            'status' => 'ok',
            'issuer' => $disc['issuer'],
            'authorization_endpoint' => $disc['authorization_endpoint'],
            'algorithms' => implode(', ', $algs),
            'keys' => count($keys),
            'callback' => Settings::redirectUri($this->request->getHeader('Host')),
            'warnings' => $warnings,
        ];
    }
}
