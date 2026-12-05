<?php

/*
 * OIDC Login: settings API (api/oidclogin/settings/...).
 */

namespace OPNsense\OIDCLogin\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\OIDCLogin\Client;
use OPNsense\OIDCLogin\Jwt;
use OPNsense\OIDCLogin\L10n;
use OPNsense\OIDCLogin\OIDCException;
use OPNsense\OIDCLogin\Settings;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'oidclogin';
    protected static $internalModelClass = 'OPNsense\OIDCLogin\OIDCLogin';

    public function searchProviderAction()
    {
        $result = $this->searchBase('providers.provider', null, 'name');
        $servers = Settings::webguiServers();
        foreach ($result['rows'] ?? [] as $i => $row) {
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
        $this->assertNotLastServer((string)$uuid);
        return $this->delBase('providers.provider', $uuid);
    }

    public function toggleProviderAction($uuid, $enabled = null)
    {
        $provider = Settings::provider((string)$uuid);
        /* toggle (no value) of an enabled provider, or explicit disable */
        if ($provider !== null && ($enabled === '0' || ($enabled === null && $provider['enabled']))) {
            $this->assertNotLastServer((string)$uuid);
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
        }
        return $result;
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
