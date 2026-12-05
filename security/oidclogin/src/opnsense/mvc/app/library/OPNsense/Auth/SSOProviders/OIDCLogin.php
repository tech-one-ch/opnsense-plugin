<?php

/*
 * OIDC Login: single sign-on container of the core (AuthenticationFactory::listSSOproviders()). Each enabled
 * provider is an authentication server of the "WebGui" service: it appears in System > Settings > Administration,
 * and its "Login using ..." link is shown on the login page once selected there.
 */

namespace OPNsense\Auth\SSOProviders;

use OPNsense\OIDCLogin\ProviderLink;
use OPNsense\OIDCLogin\Settings;

class OIDCLogin implements ISSOContainer
{
    public function listProviders(): \Generator
    {
        try {
            $providers = Settings::providers();
        } catch (\Throwable $e) {
            /* never break the login page */
            return;
        }
        foreach ($providers as $uuid => $provider) {
            if (!$provider['enabled']) {
                continue;
            }
            yield new ProviderLink([
                'id' => $provider['id'],
                'appcode' => 'oidc',
                /* printed without escaping by the core (the model refuses < > & " ' \ anyway) */
                'name' => htmlspecialchars($provider['name'], ENT_QUOTES),
                'login_uri' => '/oidc_login.php?provider=' . rawurlencode($uuid),
                'service' => 'WebGui',
                'visible' => Settings::allowedForWebgui($provider),
            ]);
        }
    }
}
