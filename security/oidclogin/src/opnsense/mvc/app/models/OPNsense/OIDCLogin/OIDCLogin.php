<?php

/*
 * OIDC Login: settings model (//OPNsense/oidclogin), one entry per OpenID Connect provider.
 */

namespace OPNsense\OIDCLogin;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class OIDCLogin extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        foreach ($this->providers->provider->iterateItems() as $uuid => $node) {
            if (!$validateFullModel && !$node->isFieldChanged()) {
                continue;
            }
            $ref = $node->__reference;
            $scheme = strtolower((string)parse_url((string)$node->issuer, PHP_URL_SCHEME));
            if ($scheme !== 'https' && !($scheme === 'http' && (string)$node->allow_http === '1')) {
                $messages->appendMessage(new Message(
                    L10n::t('The issuer must be an HTTPS URL (plain HTTP only with "Allow HTTP", for tests).'),
                    $ref . '.issuer'
                ));
            }
            if (in_array((string)$node->username_transform, ['strip_domain', 'strip_domain_lower'], true) &&
                (string)$node->email_domains === '') {
                $messages->appendMessage(new Message(
                    L10n::t('Removing the @domain part needs the list of accepted e-mail domains (else alice@other.example would become the local user alice).'),
                    $ref . '.email_domains'
                ));
            }
            if ((string)$node->create_users === '1' && (string)$node->sync_groups === '' &&
                (string)$node->default_groups === '') {
                $messages->appendMessage(new Message(
                    L10n::t('Creating users needs at least one synchronized or default group (a user without a group has no privilege).'),
                    $ref . '.create_users'
                ));
            }
        }
        return $messages;
    }
}
