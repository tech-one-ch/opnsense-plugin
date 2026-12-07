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
            if ((string)$node->create_users === '1' && (string)$node->required_groups === '' &&
                (string)$node->email_domains === '') {
                $messages->appendMessage(new Message(
                    L10n::t('Creating users needs required groups or accepted e-mail domains (else every account of the provider gets a local user).'),
                    $ref . '.create_users'
                ));
            }
            if ((string)$node->existing_users === 'bound_only' && (string)$node->bind_subject !== '1') {
                $messages->appendMessage(new Message(
                    L10n::t('Administrator-added bindings need the binding of users to their provider account.'),
                    $ref . '.existing_users'
                ));
            }
            if (str_starts_with((string)$node->id_token_alg, 'HS') && (string)$node->client_secret !== '' &&
                strlen((string)$node->client_secret) < (int)substr((string)$node->id_token_alg, 2) / 8) {
                $messages->appendMessage(new Message(
                    L10n::t('The client secret is too short for this algorithm (HS256: 32 bytes, HS384: 48, HS512: 64).'),
                    $ref . '.id_token_alg'
                ));
            }
            if ((string)$node->create_users === '1' && (string)$node->bind_subject !== '1') {
                $messages->appendMessage(new Message(
                    L10n::t('Creating users needs the binding of users to their provider account.'),
                    $ref . '.bind_subject'
                ));
            }
        }
        /* one subject per local user and one local user per subject, for each provider */
        $count = [];
        $keys = [];
        foreach ($this->bindings->binding->iterateItems() as $uuid => $node) {
            $p = (string)$node->provider;
            $keys[$uuid] = ['username' => "{$p} u " . strtolower((string)$node->username), 'subject' => "{$p} s " . (string)$node->subject];
            foreach ($keys[$uuid] as $key) {
                $count[$key] = ($count[$key] ?? 0) + 1;
            }
        }
        foreach ($this->bindings->binding->iterateItems() as $uuid => $node) {
            if (!$validateFullModel && !$node->isFieldChanged()) {
                continue;
            }
            foreach ($keys[$uuid] as $field => $key) {
                if ($count[$key] > 1) {
                    $messages->appendMessage(new Message(
                        L10n::t('This provider already has a binding for this local user or this subject.'),
                        $node->__reference . '.' . $field
                    ));
                }
            }
        }
        return $messages;
    }
}
