<?php

/*
 * OIDC Login: OpenID Connect relying party for one provider (authorization code flow with PKCE).
 *
 * Discovery document and keys (JWKS) are cached in /var/cache/oidclogin (1 hour, root only); the keys are fetched
 * again when a token is signed with an unknown key (rotation), at most once a minute. A failed discovery is
 * remembered 30 seconds (the start of a login needs no authentication). Plain PHP + curl: no OPNsense dependency.
 */

namespace OPNsense\OIDCLogin;

class Client
{
    public const CACHE_DIR = '/var/cache/oidclogin';
    private const FAIL_TTL = 30;
    private const CACHE_TTL = 3600;
    private const MAX_RESPONSE = 1048576;

    /** @var array provider settings (see Settings::provider()) */
    private $p;

    public function __construct(array $provider)
    {
        $this->p = $provider;
    }

    public function setting($name)
    {
        return $this->p[$name] ?? '';
    }

    /* issuer as configured, without a trailing slash (the discovery document says the exact value) */
    private function issuer()
    {
        return rtrim((string)$this->p['issuer'], '/');
    }

    private function checkUrl($url, $what)
    {
        $scheme = strtolower((string)parse_url((string)$url, PHP_URL_SCHEME));
        if ($scheme === 'https' || ($scheme === 'http' && !empty($this->p['allow_http']))) {
            return $url;
        }
        throw new OIDCException("{$what}: HTTPS URL required ({$url})");
    }

    /**
     * HTTP GET (POST when $post is given) returning decoded JSON. TLS always verified (system trust store or the
     * CA chosen for this provider), no redirects followed, response size limited.
     */
    private function http($url, $post = null, $authorization = null)
    {
        $this->checkUrl($url, 'request');
        $ch = curl_init($url);
        $body = '';
        $headers = ['Accept: application/json'];
        if ($authorization !== null) {
            $headers[] = 'Authorization: ' . $authorization;
        }
        $opts = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS_STR => empty($this->p['allow_http']) ? 'https' : 'https,http',
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_USERAGENT => 'OPNsense-oidclogin',
            CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use (&$body) {
                if (strlen($body) + strlen($chunk) > self::MAX_RESPONSE) {
                    return 0;
                }
                $body .= $chunk;
                return strlen($chunk);
            },
        ];
        $caDir = null;
        if (!empty($this->p['ca_pem'])) {
            /* only this CA (pinning): its own file, and an empty CA directory instead of the system one */
            $caDir = sys_get_temp_dir() . '/oidcca-' . bin2hex(random_bytes(8));
            mkdir($caDir . '/certs', 0700, true);
            file_put_contents($caDir . '/ca.pem', $this->p['ca_pem']);
            $opts[CURLOPT_CAINFO] = $caDir . '/ca.pem';
            $opts[CURLOPT_CAPATH] = $caDir . '/certs';
        }
        if ($post !== null) {
            $opts[CURLOPT_POST] = true;
            $opts[CURLOPT_POSTFIELDS] = http_build_query($post, '', '&', PHP_QUERY_RFC3986);
        }
        try {
            curl_setopt_array($ch, $opts);
            $ok = curl_exec($ch);
            $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err = curl_error($ch);
        } finally {
            if ($caDir !== null) {
                @unlink($caDir . '/ca.pem');
                @rmdir($caDir . '/certs');
                @rmdir($caDir);
            }
        }
        if ($ok === false) {
            throw new OIDCException("request to {$url} failed: {$err}");
        }
        $json = json_decode($body, true);
        if ($code != 200 || !is_array($json)) {
            /* provider error responses (RFC 6749 5.2) are short JSON objects: keep only the error fields */
            /* never the raw body of a non-JSON reply (the issuer URL could point to an internal service) */
            $detail = is_array($json) ?
                substr(preg_replace('/[^\x20-\x7e]/', '?', trim(($json['error'] ?? '') . ' ' . ($json['error_description'] ?? ''))), 0, 300) :
                'not a JSON reply (' . strlen($body) . ' bytes)';
            throw new OIDCException("HTTP {$code} from {$url}: {$detail}");
        }
        return $json;
    }

    private function cacheFile($kind)
    {
        $id = hash('sha256', $this->issuer() . "\n" . ($this->p['ca_pem'] ?? '') . "\n" . $kind);
        return self::CACHE_DIR . "/{$kind}-{$id}.json";
    }

    /* the cache directory, only when it is ours: a directory (not a link), owned by this user, mode 0700 */
    private static function cacheDir()
    {
        if (!file_exists(self::CACHE_DIR) && !is_link(self::CACHE_DIR)) {
            @mkdir(self::CACHE_DIR, 0700, true);
        }
        $st = @lstat(self::CACHE_DIR);
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();
        if ($st !== false && ($st['mode'] & 0170000) === 0040000 && $st['uid'] === $uid && ($st['mode'] & 0777) !== 0700) {
            /* our own directory with a wrong mode (created by hand): fix it */
            @chmod(self::CACHE_DIR, 0700);
            clearstatcache(true, self::CACHE_DIR);
            $st = @lstat(self::CACHE_DIR);
        }
        if ($st === false || ($st['mode'] & 0170000) !== 0040000 || $st['uid'] !== $uid || ($st['mode'] & 0777) !== 0700) {
            static $logged = false;
            if (!$logged) {
                $logged = true;
                syslog(LOG_WARNING, 'os-oidclogin: cache directory ' . self::CACHE_DIR . ' ignored (not a directory of this user with mode 0700)');
            }
            return null;
        }
        return self::CACHE_DIR;
    }

    private function cacheGet($kind, $maxAge)
    {
        if (self::cacheDir() === null) {
            return null;
        }
        $file = $this->cacheFile($kind);
        $st = @lstat($file);
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();
        if ($st !== false && ($st['mode'] & 0170000) === 0100000 && $st['uid'] === $uid && time() - $st['mtime'] < $maxAge) {
            $data = json_decode((string)@file_get_contents($file), true);
            if (is_array($data)) {
                return $data;
            }
        }
        return null;
    }

    private function cachePut($kind, array $data)
    {
        if (self::cacheDir() === null) {
            return;
        }
        /* new file with a random name (never follows an existing one), then atomic rename */
        $tmp = @tempnam(self::CACHE_DIR, 'tmp');
        if ($tmp === false || dirname($tmp) !== self::CACHE_DIR) {
            return;
        }
        @chmod($tmp, 0600);
        if (@file_put_contents($tmp, json_encode($data)) !== false) {
            @rename($tmp, $this->cacheFile($kind));
        } else {
            @unlink($tmp);
        }
    }

    /**
     * Discovery document (OpenID Connect Discovery 1.0), checked: issuer equal to the configured one, endpoints in
     * HTTPS, "code" response type.
     */
    public function discovery($refresh = false)
    {
        $disc = $refresh ? null : $this->cacheGet('discovery', self::CACHE_TTL);
        if ($disc !== null) {
            return $disc;
        }
        $failed = $refresh ? null : $this->cacheGet('failed', self::FAIL_TTL);
        if ($failed !== null) {
            throw new OIDCException('provider unavailable (last attempt less than ' . self::FAIL_TTL . ' s ago): ' .
                ($failed['message'] ?? ''));
        }
        try {
            $disc = $this->fetchDiscovery();
        } catch (OIDCException $e) {
            $this->cachePut('failed', ['message' => $e->getMessage()]);
            throw $e;
        }
        $this->cachePut('discovery', $disc);
        return $disc;
    }

    private function fetchDiscovery()
    {
        $issuer = $this->issuer();
        if ($issuer === '') {
            throw new OIDCException('no issuer configured');
        }
        $this->checkUrl($issuer, 'issuer');
        $disc = $this->http($issuer . '/.well-known/openid-configuration');
        foreach (['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
            if (empty($disc[$key]) || !is_string($disc[$key])) {
                throw new OIDCException("discovery document without {$key}");
            }
        }
        if (rtrim($disc['issuer'], '/') !== $issuer) {
            throw new OIDCException("the provider says its issuer is {$disc['issuer']}, not {$this->p['issuer']}");
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint'] as $key) {
            if (isset($disc[$key])) {
                $this->checkUrl($disc[$key], $key);
            }
        }
        if (isset($disc['response_types_supported']) && is_array($disc['response_types_supported']) &&
            !in_array('code', $disc['response_types_supported'], true)) {
            throw new OIDCException('the provider does not support the authorization code flow');
        }
        return $disc;
    }

    public function jwks($refresh = false)
    {
        if (!$refresh) {
            $jwks = $this->cacheGet('jwks', self::CACHE_TTL);
            if ($jwks !== null) {
                return $jwks;
            }
        } else {
            /* refetch at most once a minute (a token signed with an unknown key must not trigger a request flood) */
            $jwks = $this->cacheGet('jwks', 60);
            if ($jwks !== null) {
                return $jwks;
            }
        }
        $data = $this->http($this->discovery()['jwks_uri']);
        if (!isset($data['keys']) || !is_array($data['keys'])) {
            throw new OIDCException('invalid key set (JWKS) from the provider');
        }
        $this->cachePut('jwks', $data['keys']);
        return $data['keys'];
    }

    public static function pkceChallenge($verifier)
    {
        return Jwt::b64urlEncode(hash('sha256', $verifier, true));
    }

    public function authorizeUrl($redirectUri, $state, $nonce, $verifier)
    {
        $disc = $this->discovery();
        $params = [
            'response_type' => 'code',
            'client_id' => $this->p['client_id'],
            'redirect_uri' => $redirectUri,
            'scope' => $this->p['scopes'],
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => self::pkceChallenge($verifier),
            'code_challenge_method' => 'S256',
        ];
        if (!empty($this->p['prompt'])) {
            $params['prompt'] = $this->p['prompt'];
        }
        $url = $disc['authorization_endpoint'];
        return $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Exchange the authorization code at the token endpoint. Client authentication: client_secret_basic (default
     * of the specification), client_secret_post when the provider only announces that one, none (public client,
     * PKCE only) without a secret.
     */
    public function exchangeCode($code, $verifier, $redirectUri)
    {
        $disc = $this->discovery();
        $post = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'code_verifier' => $verifier,
        ];
        $url = $disc['token_endpoint'];
        $secret = (string)($this->p['client_secret'] ?? '');
        $methods = $disc['token_endpoint_auth_methods_supported'] ?? ['client_secret_basic'];
        $methods = is_array($methods) ? $methods : ['client_secret_basic'];
        if ($secret === '') {
            $post['client_id'] = $this->p['client_id'];
            $tokens = $this->http($url, $post);
        } elseif (!in_array('client_secret_basic', $methods, true) && in_array('client_secret_post', $methods, true)) {
            $post['client_id'] = $this->p['client_id'];
            $post['client_secret'] = $secret;
            $tokens = $this->http($url, $post);
        } else {
            /* RFC 6749 2.3.1: id and secret form-urlencoded before the base64 encoding */
            $basic = base64_encode(rawurlencode($this->p['client_id']) . ':' . rawurlencode($secret));
            $tokens = $this->http($url, $post, 'Basic ' . $basic);
        }
        if (empty($tokens['id_token']) || !is_string($tokens['id_token'])) {
            throw new OIDCException('the token response has no ID token (is "openid" in the scopes?)');
        }
        if (isset($tokens['token_type']) && (!is_string($tokens['token_type']) || strcasecmp($tokens['token_type'], 'Bearer') !== 0)) {
            throw new OIDCException('unexpected token type');
        }
        /* RFC 6750 b64token: the access token goes into an HTTP header (UserInfo) */
        if (isset($tokens['access_token']) &&
            (!is_string($tokens['access_token']) || !preg_match('#^[A-Za-z0-9._~+/-]{1,8192}=*$#', $tokens['access_token']))) {
            throw new OIDCException('invalid access token in the token response');
        }
        return $tokens;
    }

    /**
     * Verify the ID token: signature (keys fetched again once, at most once a minute, when no key matches or the
     * signature is wrong: rotation, or a key replaced under the same kid), then the claims.
     */
    public function verifyIdToken($idToken, $nonce)
    {
        $disc = $this->discovery();
        $allowed = $this->allowedAlgorithms($disc);
        if (empty($allowed)) {
            throw new OIDCException('no usable ID token signature algorithm (choose one in the provider settings)');
        }
        $secret = (string)($this->p['client_secret'] ?? '');
        try {
            [, $claims] = Jwt::verify($idToken, $this->jwks(), $secret, $allowed);
        } catch (OIDCKeyException $e) {
            [, $claims] = Jwt::verify($idToken, $this->jwks(true), $secret, $allowed);
        }
        return Jwt::validateClaims($claims, $disc['issuer'], $this->p['client_id'], $nonce);
    }

    /**
     * ID token algorithms accepted: the one chosen in the settings, else the asymmetric ones the provider announces
     * (RS256 when it announces none, the default of the specification). HMAC (client secret) only when chosen.
     */
    public function allowedAlgorithms(array $disc)
    {
        $chosen = (string)($this->p['id_token_alg'] ?? '');
        if ($chosen !== '') {
            return in_array($chosen, Jwt::supportedAlgorithms(), true) ? [$chosen] : [];
        }
        $announced = $disc['id_token_signing_alg_values_supported'] ?? null;
        if (!is_array($announced) || empty($announced)) {
            return ['RS256'];
        }
        return array_values(array_intersect(Jwt::asymmetricAlgorithms(), $announced));
    }

    /**
     * Claims of the UserInfo endpoint (merged under the ID token claims). The subject must be the same.
     */
    public function userinfo($accessToken, array $idClaims)
    {
        $disc = $this->discovery();
        if (empty($disc['userinfo_endpoint'])) {
            throw new OIDCException('the provider has no UserInfo endpoint');
        }
        if (!is_string($accessToken) || $accessToken === '') {
            throw new OIDCException('no access token to call the UserInfo endpoint');
        }
        $info = $this->http($disc['userinfo_endpoint'], null, 'Bearer ' . $accessToken);
        if (($info['sub'] ?? null) !== $idClaims['sub']) {
            throw new OIDCException('UserInfo subject differs from the ID token subject');
        }
        /* the ID token wins for every claim it has (iss, aud, nonce...) */
        return $idClaims + $info;
    }
}
