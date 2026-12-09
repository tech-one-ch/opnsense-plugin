<?php

/*
 * OIDC Login: ID token (JWS) signature and claims verification.
 */

namespace OPNsense\OIDCLogin;

/**
 * ID token (JWS compact serialization) verification. Plain PHP (openssl, hash): no OPNsense dependency, so the
 * unit tests (tests/run.php) run anywhere.
 *
 * Supported: RS256/384/512 (RSA keys of the JWKS), ES256/384/512 (EC keys P-256/384/521 of the JWKS) and
 * HS256/384/512 (the client secret, OpenID Connect Core 10.1). "none" and every other algorithm are refused.
 */
class Jwt
{
    /* alg => [key type, openssl / hash algorithm, EC coordinate length] */
    private const ALGS = [
        'RS256' => ['RSA', OPENSSL_ALGO_SHA256, 0],
        'RS384' => ['RSA', OPENSSL_ALGO_SHA384, 0],
        'RS512' => ['RSA', OPENSSL_ALGO_SHA512, 0],
        'ES256' => ['EC', OPENSSL_ALGO_SHA256, 32],
        'ES384' => ['EC', OPENSSL_ALGO_SHA384, 48],
        'ES512' => ['EC', OPENSSL_ALGO_SHA512, 66],
        'HS256' => ['oct', 'sha256', 0],
        'HS384' => ['oct', 'sha384', 0],
        'HS512' => ['oct', 'sha512', 0],
    ];

    /* curve name => [DER of the curve OID, coordinate length] */
    private const CURVES = [
        'P-256' => ["\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", 32],
        'P-384' => ["\x06\x05\x2b\x81\x04\x00\x22", 48],
        'P-521' => ["\x06\x05\x2b\x81\x04\x00\x23", 66],
    ];

    /* asymmetric algorithms (the default: signed with a key of the provider, not with the client secret) */
    public static function asymmetricAlgorithms()
    {
        return array_values(array_filter(array_keys(self::ALGS), fn($a) => self::ALGS[$a][0] !== 'oct'));
    }

    public static function supportedAlgorithms()
    {
        return array_keys(self::ALGS);
    }

    public static function b64urlEncode($data)
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function b64urlDecode($data)
    {
        if (!is_string($data) || !preg_match('/^[A-Za-z0-9_-]*$/', $data)) {
            throw new OIDCException('invalid base64url data');
        }
        $res = base64_decode(strtr($data, '-_', '+/') . str_repeat('=', (4 - strlen($data) % 4) % 4), true);
        if ($res === false) {
            throw new OIDCException('invalid base64url data');
        }
        return $res;
    }

    /**
     * Split and decode a compact JWS.
     * @return array [header, claims, signing input, signature]
     */
    public static function decode($jwt)
    {
        if (!is_string($jwt) || strlen($jwt) > 65536) {
            throw new OIDCException('malformed token');
        }
        $parts = explode('.', $jwt);
        if (count($parts) != 3) {
            throw new OIDCException('malformed token (an encrypted ID token is not supported)');
        }
        $header = json_decode(self::b64urlDecode($parts[0]), true);
        $claims = json_decode(self::b64urlDecode($parts[1]), true);
        if (!is_array($header) || !is_array($claims) || array_is_list($claims) && !empty($claims)) {
            throw new OIDCException('malformed token');
        }
        if (isset($header['crit'])) {
            /* RFC 7515 4.1.11: no extension is understood here */
            throw new OIDCException('token with critical header extensions');
        }
        return [$header, $claims, $parts[0] . '.' . $parts[1], self::b64urlDecode($parts[2])];
    }

    /**
     * Verify the signature of a token.
     * @param string $jwt the token
     * @param array $jwks the "keys" array of the provider's JWKS
     * @param string $secret client secret (HS* algorithms), empty: HS* refused
     * @param array $allowed algorithms the provider announces (empty: every supported one)
     * @return array [header, claims]
     */
    public static function verify($jwt, array $jwks, $secret, array $allowed = [])
    {
        [$header, $claims, $input, $signature] = self::decode($jwt);
        $alg = $header['alg'] ?? '';
        if (!is_string($alg) || !isset(self::ALGS[$alg])) {
            throw new OIDCException('unsupported signature algorithm: ' . (is_string($alg) ? $alg : 'invalid'));
        }
        /* RFC 8725 3.1: only the algorithms expected for this provider (never "any") */
        if (!is_array($allowed) || !in_array($alg, $allowed, true)) {
            throw new OIDCException("signature algorithm {$alg} not allowed for this provider (allowed: " .
                (is_array($allowed) && $allowed ? implode(', ', $allowed) : 'none') . ')');
        }
        [$kty, $hashAlg, $coordLen] = self::ALGS[$alg];
        if ($kty === 'oct') {
            /* RFC 7518 3.2: a key at least as long as the hash output */
            if (!is_string($secret) || strlen($secret) < strlen(hash($hashAlg, '', true))) {
                throw new OIDCException("{$alg} needs a client secret of at least " . strlen(hash($hashAlg, '', true)) . ' bytes');
            }
            if (!hash_equals(hash_hmac($hashAlg, $input, $secret, true), $signature)) {
                throw new OIDCException("invalid token signature ({$alg} must be signed with the client secret; " .
                    'some providers, e.g. Keycloak, use another key: choose RS256 or ES256 there)');
            }
            return [$header, $claims];
        }
        if ($kty === 'EC') {
            if (strlen($signature) != 2 * $coordLen) {
                throw new OIDCException('invalid token signature');
            }
            $signature = self::ecdsaRawToDer($signature, $coordLen);
        }
        $kid = $header['kid'] ?? null;
        $candidates = 0;
        foreach ($jwks as $jwk) {
            if (!is_array($jwk) || ($jwk['kty'] ?? '') !== $kty) {
                continue;
            }
            if (isset($jwk['use']) && $jwk['use'] !== 'sig') {
                continue;
            }
            if (isset($jwk['key_ops']) && (!is_array($jwk['key_ops']) || !in_array('verify', $jwk['key_ops'], true))) {
                continue;
            }
            if (isset($jwk['alg']) && $jwk['alg'] !== $alg) {
                continue;
            }
            if ($kid !== null && ($jwk['kid'] ?? null) !== $kid) {
                continue;
            }
            if ($kty === 'EC' && (!is_string($jwk['crv'] ?? null) || (self::CURVES[$jwk['crv']][1] ?? 0) !== $coordLen)) {
                continue;
            }
            $candidates++;
            try {
                $pem = self::jwkToPem($jwk);
            } catch (OIDCException $e) {
                continue;
            }
            $key = openssl_pkey_get_public($pem);
            if ($key !== false && openssl_verify($input, $signature, $key, $hashAlg) === 1) {
                return [$header, $claims];
            }
        }
        if ($candidates == 0) {
            throw new OIDCKeyException('no matching signing key in the provider keys (JWKS)');
        }
        /* a key problem as well: the provider may have replaced the key under the same kid (keys fetched again) */
        throw new OIDCKeyException('invalid token signature');
    }

    /**
     * Check the claims of an ID token (OpenID Connect Core 3.1.3.7).
     * @return array the claims
     */
    public static function validateClaims(array $claims, $issuer, $clientId, $nonce, $now = null, $leeway = 60)
    {
        $now = $now ?? time();
        if (!isset($claims['iss']) || $claims['iss'] !== $issuer) {
            throw new OIDCException('ID token issuer mismatch');
        }
        $aud = $claims['aud'] ?? null;
        $aud = is_string($aud) ? [$aud] : $aud;
        if (!is_array($aud) || !in_array($clientId, $aud, true)) {
            throw new OIDCException('ID token audience mismatch');
        }
        if (isset($claims['azp']) && $claims['azp'] !== $clientId) {
            throw new OIDCException('ID token authorized party (azp) mismatch');
        }
        if (count($aud) > 1 && !isset($claims['azp'])) {
            throw new OIDCException('ID token with several audiences and no authorized party (azp)');
        }
        /* NumericDate: a JSON number, finite (not a string, not 1e999) */
        $date = fn($v) => (is_int($v) || is_float($v)) && is_finite((float)$v);
        if (!isset($claims['exp']) || !$date($claims['exp']) || $claims['exp'] + $leeway < $now) {
            throw new OIDCException('ID token expired');
        }
        if (!isset($claims['iat']) || !$date($claims['iat']) || $claims['iat'] - $leeway > $now) {
            throw new OIDCException('ID token issued in the future (check the clocks)');
        }
        if (isset($claims['nbf']) && (!$date($claims['nbf']) || $claims['nbf'] - $leeway > $now)) {
            throw new OIDCException('ID token not valid yet (check the clocks)');
        }
        if (!isset($claims['nonce']) || !is_string($claims['nonce']) || !hash_equals($nonce, $claims['nonce'])) {
            throw new OIDCException('ID token nonce mismatch');
        }
        if (!isset($claims['sub']) || !is_string($claims['sub']) || $claims['sub'] === '') {
            throw new OIDCException('ID token without subject (sub)');
        }
        return $claims;
    }

    /* DER helpers */
    private static function derLen($len)
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $bytes = ltrim(pack('N', $len), "\0");
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function derInt($bin)
    {
        $bin = ltrim($bin, "\0");
        if ($bin === '' || ord($bin[0]) > 0x7f) {
            $bin = "\0" . $bin;
        }
        return "\x02" . self::derLen(strlen($bin)) . $bin;
    }

    private static function derSeq($content)
    {
        return "\x30" . self::derLen(strlen($content)) . $content;
    }

    private static function ecdsaRawToDer($raw, $len)
    {
        return self::derSeq(self::derInt(substr($raw, 0, $len)) . self::derInt(substr($raw, $len)));
    }

    /**
     * Public key of a JWK (RSA or EC) as PEM (SubjectPublicKeyInfo).
     */
    public static function jwkToPem(array $jwk)
    {
        $kty = $jwk['kty'] ?? '';
        if ($kty === 'RSA') {
            if (!is_string($jwk['n'] ?? null) || !is_string($jwk['e'] ?? null)) {
                throw new OIDCException('invalid RSA key');
            }
            $n = ltrim(self::b64urlDecode($jwk['n']), "\0");
            if (strlen($n) < 256 || (strlen($n) == 256 && ord($n[0]) < 0x80)) {
                throw new OIDCException('RSA key shorter than 2048 bits');
            }
            $e = ltrim(self::b64urlDecode($jwk['e']), "\0");
            /* public exponent: odd, at least 3, at most 64 bits */
            if ($e === '' || strlen($e) > 8 || (ord($e[strlen($e) - 1]) & 1) === 0 || (strlen($e) == 1 && ord($e) < 3)) {
                throw new OIDCException('invalid RSA public exponent');
            }
            $rsa = self::derSeq(self::derInt($n) . self::derInt($e));
            $alg = self::derSeq("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
        } elseif ($kty === 'EC') {
            $crv = $jwk['crv'] ?? '';
            if (!isset(self::CURVES[$crv]) || !is_string($jwk['x'] ?? null) || !is_string($jwk['y'] ?? null)) {
                throw new OIDCException('invalid EC key');
            }
            [$oid, $len] = self::CURVES[$crv];
            $x = self::b64urlDecode($jwk['x']);
            $y = self::b64urlDecode($jwk['y']);
            if (strlen($x) != $len || strlen($y) != $len) {
                throw new OIDCException('invalid EC key');
            }
            $rsa = "\x04" . $x . $y;
            $alg = self::derSeq("\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" . $oid);
        } else {
            throw new OIDCException('unsupported key type');
        }
        $bits = "\x03" . self::derLen(strlen($rsa) + 1) . "\0" . $rsa;
        $spki = self::derSeq($alg . $bits);
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }
}
