<?php

/*
 * OIDC Login: login entry point and callback (/oidc_login.php), outside of the GUI login (no guiconfig.inc).
 *
 * 1. /oidc_login.php?provider=<uuid>[&redir=<local url>]: checks the provider (enabled and selected as web GUI
 *    authentication server), stores state, nonce and PKCE verifier in the PHP session, redirects to the provider.
 * 2. /oidc_login.php?code=...&state=...: single use state of this session (10 minutes), code exchange, ID token
 *    verification, optional UserInfo, user mapping (claim -> local user, required groups, creation and group
 *    synchronization), then the GUI session is opened as session_auth() does after a password login.
 */

namespace OPNsense\OIDCLogin;

use OPNsense\Core\Config;

class LoginFlow
{
    private const STATE_TTL = 600;
    private const MAX_PENDING = 5;

    private $provider = null;

    private function log($message, $priority = LOG_ERR)
    {
        $who = $this->provider !== null ? " (provider {$this->provider['name']})" : '';
        /* claim values end up in the message: printable ASCII only, bounded (no forged log lines) */
        $line = sprintf('OIDC login%s from %s: %s', $who, $_SERVER['REMOTE_ADDR'] ?? '?', (string)$message);
        auth_log(substr(preg_replace('/[^\x20-\x7e]/', '?', $line), 0, 1200), $priority);
    }

    private function startSession()
    {
        /* same cookie as the GUI login (authgui.inc session_auth()) */
        $https = (string)Config::getInstance()->object()->system->webgui->protocol !== 'http';
        $params = session_get_cookie_params();
        session_set_cookie_params($params['lifetime'], $params['path'], null, $https, true);
        session_set_cookie_params(['SameSite' => 'Lax']);
        session_start();
    }

    private function fail(OIDCException $e)
    {
        $this->log('failed: ' . $e->getMessage());
        $texts = [
            'expired' => L10n::t('The login request is unknown or expired. Start again from the login page.'),
            'denied' => L10n::t('This account is not allowed to log in to this firewall.'),
            'error' => L10n::t('The login failed. The reason is in the audit log of the firewall (System > Log Files > Audit).'),
        ];
        $text = $texts[$e->category] ?? $texts['error'];
        http_response_code($e->category === 'error' ? 500 : 403);
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');
        header('X-Frame-Options: DENY');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'");
        $title = htmlspecialchars(L10n::t('Single sign-on failed'), ENT_QUOTES);
        $back = htmlspecialchars(L10n::t('Back to the login page'), ENT_QUOTES);
        echo "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{$title}</title></head>" .
            '<body style="font-family:sans-serif;max-width:40em;margin:4em auto">' .
            "<h3>{$title}</h3><p>" . htmlspecialchars($text, ENT_QUOTES) . "</p><p><a href=\"/\">{$back}</a></p>" .
            '</body></html>';
        exit;
    }

    private function redirect($url)
    {
        header('Cache-Control: no-store');
        header('Location: ' . $url);
        exit;
    }

    public function run()
    {
        $this->startSession();
        try {
            if (isset($_GET['code']) || isset($_GET['error']) || isset($_GET['state'])) {
                $this->callback();
            } else {
                $this->start();
            }
        } catch (OIDCException $e) {
            $this->fail($e);
        } catch (\Throwable $e) {
            $this->fail(new OIDCException(get_class($e) . ': ' . $e->getMessage()));
        }
    }

    private function loadProvider($uuid)
    {
        $provider = is_string($uuid) ? Settings::provider($uuid) : null;
        if ($provider === null) {
            throw new OIDCException('unknown provider', 'expired');
        }
        $this->provider = $provider;
        if (!Settings::allowedForWebgui($provider)) {
            throw new OIDCException('provider disabled, or not selected as authentication server in System > Settings > Administration', 'denied');
        }
        return $provider;
    }

    private function redirectUri()
    {
        $uri = Settings::redirectUri($_SERVER['HTTP_HOST'] ?? '');
        if ($uri === null) {
            throw new OIDCException('host name not accepted (DNS rebind check): ' . substr((string)($_SERVER['HTTP_HOST'] ?? ''), 0, 100));
        }
        return $uri;
    }

    private function start()
    {
        $provider = $this->loadProvider($_GET['provider'] ?? null);
        $client = new Client($provider);
        $redirectUri = $this->redirectUri();
        $redir = (new \OPNsense\Core\SanitizeFilter())->sanitize((string)($_GET['redir'] ?? ''), 'local_uri');
        $pending = $_SESSION['oidclogin'] ?? [];
        $pending = is_array($pending) ? $pending : [];
        /* forget expired requests, keep the newest few (several tabs) */
        $pending = array_filter($pending, function ($p) {
            return is_array($p) && time() - ($p['time'] ?? 0) < self::STATE_TTL;
        });
        while (count($pending) >= self::MAX_PENDING) {
            array_shift($pending);
        }
        $state = Jwt::b64urlEncode(random_bytes(32));
        $entry = [
            'provider' => $provider['uuid'],
            'nonce' => Jwt::b64urlEncode(random_bytes(32)),
            'verifier' => Jwt::b64urlEncode(random_bytes(48)),
            'redirect_uri' => $redirectUri,
            /* the core filter already refuses schemes, hosts, "//", "\" and ".."; checked again here */
            'redir' => is_string($redir) && preg_match('#^/(?![/\\\\])[\x21-\x7e]{0,2047}$#', $redir) ? $redir : '',
            'time' => time(),
        ];
        $url = $client->authorizeUrl($redirectUri, $state, $entry['nonce'], $entry['verifier']);
        $pending[$state] = $entry;
        $_SESSION['oidclogin'] = $pending;
        session_write_close();
        $this->redirect($url);
    }

    private function callback()
    {
        $state = $_GET['state'] ?? '';
        $pending = $_SESSION['oidclogin'] ?? [];
        $entry = (is_string($state) && is_array($pending)) ? ($pending[$state] ?? null) : null;
        if (is_array($pending) && is_string($state)) {
            /* single use */
            unset($pending[$state]);
            $_SESSION['oidclogin'] = $pending;
        }
        if (!is_array($entry) || time() - ($entry['time'] ?? 0) >= self::STATE_TTL) {
            throw new OIDCException('unknown, already used or expired state (start again from the login page)', 'expired');
        }
        $provider = $this->loadProvider($entry['provider']);
        if (isset($_GET['error'])) {
            $error = substr(preg_replace('/[^\x20-\x7e]/', '', (string)$_GET['error']), 0, 100);
            $desc = substr(preg_replace('/[^\x20-\x7e]/', '', (string)($_GET['error_description'] ?? '')), 0, 300);
            throw new OIDCException("the provider returned an error: {$error} {$desc}",
                in_array($error, ['access_denied', 'login_required', 'consent_required'], true) ? 'denied' : 'error');
        }
        $code = $_GET['code'] ?? '';
        if (!is_string($code) || $code === '' || strlen($code) > 4096) {
            throw new OIDCException('no authorization code in the callback');
        }
        /* RFC 9207 mix-up protection: checked when sent, required when the provider announces it */
        $disc = (new Client($provider))->discovery();
        if (isset($_GET['iss']) || ($disc['authorization_response_iss_parameter_supported'] ?? false) === true) {
            if (!isset($_GET['iss']) || !is_string($_GET['iss']) || $_GET['iss'] !== $disc['issuer']) {
                throw new OIDCException('the callback comes from another issuer, or without it (iss parameter)');
            }
        }
        $client = new Client($provider);
        $tokens = $client->exchangeCode($code, $entry['verifier'], $entry['redirect_uri']);
        $claims = $client->verifyIdToken($tokens['id_token'], $entry['nonce']);
        if ($provider['userinfo']) {
            $claims = $client->userinfo($tokens['access_token'] ?? '', $claims);
        }
        $username = $this->mapUser($provider, $claims);
        $this->openSession($username, $claims, $entry['redir']);
    }

    /* claim value -> local user name, all checks, creation and group synchronization */
    private function mapUser(array $provider, array $claims)
    {
        /* OpenID Connect: sub is an ASCII string of 255 characters at most (also shown in the bindings grid) */
        if (!Rules::validSubject($claims['sub'])) {
            throw new OIDCException('subject (sub) is not 1 to 255 printable ASCII characters');
        }
        $value = $claims[$provider['username_claim']] ?? null;
        if (!is_string($value) || $value === '') {
            throw new OIDCException("no \"{$provider['username_claim']}\" claim (user name) for subject {$claims['sub']}", 'denied');
        }
        $local = $value;
        $domain = null;
        if (!empty($provider['email_domains'])) {
            /* exactly one @: the part checked is the part removed */
            if (substr_count($value, '@') !== 1) {
                throw new OIDCException('user name ' . substr($value, 0, 100) . ' is not an e-mail address', 'denied');
            }
            [$local, $domain] = explode('@', $value);
            if (!in_array(strtolower($domain), $provider['email_domains'], true)) {
                throw new OIDCException('user name ' . substr($value, 0, 100) . ' is not in an accepted e-mail domain', 'denied');
            }
        }
        /* identity based on an e-mail address: it must be the address the provider verified (email claim with
           email_verified true), unless the administrator trusts the claim explicitly */
        $byEmail = $provider['username_claim'] === 'email' || $domain !== null || str_contains($value, '@') ||
            (isset($claims['email']) && is_string($claims['email']) && strcasecmp($claims['email'], $value) === 0);
        if ($byEmail && !$provider['trust_email']) {
            $verified = ($claims['email_verified'] ?? null) === true || ($claims['email_verified'] ?? null) === 'true';
            $same = isset($claims['email']) && is_string($claims['email']) && strcasecmp($claims['email'], $value) === 0;
            if (!$same || !$verified) {
                throw new OIDCException('e-mail address ' . substr($value, 0, 100) . ' not verified by the provider (' .
                    (!$same ? 'not the email claim' : 'email_verified ' . (array_key_exists('email_verified', $claims) ? 'false' : 'missing')) .
                    ')', 'denied');
            }
        }
        $username = $value;
        if (in_array($provider['username_transform'], ['strip_domain', 'strip_domain_lower'], true)) {
            $username = $local;
        }
        if (in_array($provider['username_transform'], ['lower', 'strip_domain_lower'], true)) {
            $username = strtolower($username);
        }
        if (!Rules::validUsername($username)) {
            throw new OIDCException('user name not valid for a local user: ' . substr($username, 0, 64), 'denied');
        }
        $groups = [];
        if ($provider['groups_claim'] !== '') {
            $raw = $claims[$provider['groups_claim']] ?? [];
            $groups = is_array($raw) ? array_values(array_filter($raw, 'is_string')) : (is_string($raw) ? [$raw] : []);
        }
        /* exact match: at the provider, "Admins" and "admins" can be two different groups */
        if (!empty($provider['required_groups']) && empty(array_intersect($provider['required_groups'], $groups))) {
            throw new OIDCException("user {$username} is in none of the required groups", 'denied');
        }
        /* before any change (user creation, groups): the binding of this user name must match */
        $local = $this->localUser($username);
        $bind = $provider['bind_subject'] || $provider['existing_users'] === 'bound_only';
        /* new: to record after a successful login; adopt: bound by name only (added in advance, or by version
           0.1.0), the local user is recorded at this login; bound: same account and same local user as before */
        $binding = $bind ? Bindings::check($provider['uuid'], $claims['sub'], $username, $this->userUuid($local)) : 'none';
        $newBinding = $binding === 'new';
        if (!$provider['allow_root'] && ($username === 'root' || ($local !== null && (string)$local->scope === 'system'))) {
            throw new OIDCException("user {$username} is a system account (allow it in the provider settings)", 'denied');
        }
        if ($local === null && ($other = $this->localUser($username, true)) !== null) {
            /* never a second user that differs only in case (Alice / alice) */
            throw new OIDCException("no local user {$username}, but a local user " . (string)$other->name .
                ' (case differs: check the user name transformation)', 'denied');
        }
        if ($local !== null) {
            /* an existing user: its own checks come before any change of its groups */
            $this->checkLocalUser($local);
            if ($newBinding && $provider['existing_users'] === 'bound_only') {
                throw new OIDCException("local user {$username} has no binding for subject {$claims['sub']} " .
                    '(existing users need a binding added by an administrator)', 'denied');
            }
        }
        if ($provider['create_users'] || !empty($provider['sync_groups']) || !empty($provider['default_groups'])) {
            if ($local === null && !$provider['create_users']) {
                throw new OIDCException("no local user {$username} (user creation is off)", 'denied');
            }
            $created = $local === null;
            $sync = new GroupSync();
            $sync->sync($username, $groups, $provider['sync_groups'], $provider['default_groups'], $provider['create_users']);
            Config::getInstance()->forceReload();
            $local = $this->localUser($username);
            if ($created && $local !== null) {
                /* the core gives a new user the id of a deleted one, and leaves that id in the groups of the
                   deleted user: a user created here is only in the groups of this provider */
                $stale = $sync->stripForeign((string)$local->name, array_merge($provider['sync_groups'], $provider['default_groups']));
                if (!empty($stale)) {
                    $this->log(sprintf("new local user '%s' (uid %s) removed from %s: membership left by a deleted user with the same uid",
                        (string)$local->name, (string)$local->uid, implode(', ', $stale)), LOG_WARNING);
                    Config::getInstance()->forceReload();
                    $local = $this->localUser($username);
                }
            }
            if ($created && $local !== null && $newBinding) {
                /* a user created for this account belongs to it, even if a check below refuses this login */
                $this->bind($provider, $claims['sub'], $local);
                $newBinding = false;
            }
        }
        if ($local === null) {
            throw new OIDCException("no local user {$username}" .
                ($provider['create_users'] ? ' (not created: no synchronized or default group for this user)' : ''), 'denied');
        }
        $this->checkLocalUser($local);
        $landing = (new \OPNsense\Core\ACL())->getLandingPage((string)$local->name);
        if (!is_string($landing) || str_contains($landing, 'logout')) {
            /* no page allowed (no group, no privilege): the GUI would log the user out at once */
            throw new OIDCException("user {$username} has no privilege (no group?)", 'denied');
        }
        if ($newBinding) {
            $this->bind($provider, $claims['sub'], $local);
        } elseif ($binding === 'adopt' &&
            Bindings::adopt($provider['uuid'], $claims['sub'], (string)$local->name, (string)$this->userUuid($local))) {
            $this->log(sprintf("binding of local user '%s' to subject %s completed (local user recorded)", (string)$local->name, $claims['sub']), LOG_NOTICE);
        }
        return (string)$local->name;
    }

    /* uuid of a local user (config.xml attribute), null without a user */
    private function userUuid($local)
    {
        return $local !== null ? (string)($local->attributes()['uuid'] ?? '') : null;
    }

    private function bind(array $provider, $subject, $local)
    {
        $username = (string)$local->name;
        if (Bindings::add($provider['uuid'], $subject, $username, (string)$this->userUuid($local))) {
            $this->log(sprintf("local user '%s' bound to subject %s", $username, $subject), LOG_NOTICE);
        }
    }

    private function localUser($username, $anyCase = false)
    {
        foreach (Config::getInstance()->object()->system->user ?? [] as $user) {
            if ((string)$user->name === $username || ($anyCase && strcasecmp((string)$user->name, $username) === 0)) {
                return $user;
            }
        }
        return null;
    }

    /* disabled, expired, web GUI constraints of the core */
    private function checkLocalUser($local)
    {
        $username = (string)$local->name;
        if ((string)$local->disabled === '1') {
            throw new OIDCException("local user {$username} is disabled", 'denied');
        }
        $expires = (string)$local->expires;
        if ($expires !== '' && strtotime($expires) !== false && strtotime($expires) < time()) {
            throw new OIDCException("local user {$username} is expired", 'denied');
        }
        $service = new \OPNsense\Auth\Services\WebGui();
        $service->setUserName($username);
        if (!$service->checkConstraints()) {
            throw new OIDCException("user {$username} may not log in to the web GUI", 'denied');
        }
    }

    private function openSession($username, array $claims, $redir)
    {
        $landing = (new \OPNsense\Core\ACL())->getLandingPage($username);
        if (!is_string($landing) || str_contains($landing, 'logout')) {
            /* no page allowed (no group, no privilege): the GUI would log the user out at once */
            throw new OIDCException("user {$username} has no privilege (no group?)", 'denied');
        }
        /* same session values as session_auth() after a password login; new id against session fixation
           (the session is still open: started by run()) */
        session_regenerate_id(true);
        $_SESSION = [];
        $_SESSION['Username'] = $username;
        $_SESSION['last_access'] = time();
        $_SESSION['protocol'] = (string)Config::getInstance()->object()->system->webgui->protocol;
        $_SESSION['oidclogin_provider'] = $this->provider['uuid'];
        session_write_close();
        $this->log(sprintf("successful login for user '%s' (subject %s)", $username, $claims['sub']), LOG_NOTICE);
        if ($redir !== '') {
            $this->redirect($redir);
        }
        $this->redirect('/' . $landing);
    }
}
