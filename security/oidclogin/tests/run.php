<?php

/*
 * OIDC Login: unit tests of the ID token verification (Jwt.php). Plain PHP with openssl, no OPNsense needed.
 * Usage: php security/oidclogin/tests/run.php   (exit code 1 when a test fails)
 */

namespace OPNsense\OIDCLogin;

$dir = __DIR__ . '/../src/opnsense/mvc/app/models/OPNsense/OIDCLogin/';
require_once $dir . 'OIDCException.php';
require_once $dir . 'OIDCKeyException.php';
require_once $dir . 'Jwt.php';

$failures = 0;
$count = 0;

function check($name, $cond)
{
    global $failures, $count;
    $count++;
    if (!$cond) {
        $failures++;
        echo "FAIL: {$name}\n";
    }
}

/* expect an exception (optionally of a class, with a message part) */
function throws($name, callable $fn, $class = OIDCException::class, $part = '')
{
    try {
        $fn();
        check("{$name} (no exception)", false);
    } catch (\Throwable $e) {
        check("{$name} ({$e->getMessage()})", $e instanceof $class && ($part === '' || str_contains($e->getMessage(), $part)));
    }
}

function b64($d)
{
    return Jwt::b64urlEncode($d);
}

function rsaKey($bits = 2048)
{
    $key = openssl_pkey_new(['private_key_bits' => $bits, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $d = openssl_pkey_get_details($key);
    return [$key, ['kty' => 'RSA', 'kid' => 'rsa1', 'use' => 'sig', 'n' => b64($d['rsa']['n']), 'e' => b64($d['rsa']['e'])]];
}

function ecKey($curve, $crv, $kid)
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    $d = openssl_pkey_get_details($key);
    $len = ['P-256' => 32, 'P-384' => 48, 'P-521' => 66][$crv];
    $pad = function ($v) use ($len) {
        return str_pad($v, $len, "\0", STR_PAD_LEFT);
    };
    return [$key, ['kty' => 'EC', 'kid' => $kid, 'crv' => $crv, 'x' => b64($pad($d['ec']['x'])), 'y' => b64($pad($d['ec']['y']))], $len];
}

/* DER ECDSA signature -> raw r||s */
function derToRaw($der, $len)
{
    $pos = 2;
    if (ord($der[1]) & 0x80) {
        $pos += ord($der[1]) & 0x7f;
    }
    $out = '';
    for ($i = 0; $i < 2; $i++) {
        $l = ord($der[$pos + 1]);
        $v = ltrim(substr($der, $pos + 2, $l), "\0");
        $out .= str_pad($v, $len, "\0", STR_PAD_LEFT);
        $pos += 2 + $l;
    }
    return $out;
}

function sign(array $header, array $claims, $key, $len = 0)
{
    $input = b64(json_encode($header)) . '.' . b64(json_encode($claims));
    $alg = $header['alg'];
    if ($alg[0] === 'H') {
        $sig = hash_hmac('sha' . substr($alg, 2), $input, $key, true);
    } else {
        openssl_sign($input, $sig, $key, ['256' => OPENSSL_ALGO_SHA256, '384' => OPENSSL_ALGO_SHA384, '512' => OPENSSL_ALGO_SHA512][substr($alg, 2)]);
        if ($alg[0] === 'E') {
            $sig = derToRaw($sig, $len);
        }
    }
    return $input . '.' . b64($sig);
}

$now = time();
$iss = 'https://idp.example.com/realms/test';
$claims = ['iss' => $iss, 'aud' => 'opnsense', 'sub' => 'user-1', 'exp' => $now + 300, 'iat' => $now, 'nonce' => 'n0nce',
    'preferred_username' => 'alice'];

[$rsa, $rsaJwk] = rsaKey();
[$rsa2, $rsaJwk2] = rsaKey();
$rsaJwk2['kid'] = 'rsa2';
[$ec256, $ecJwk256, $l256] = ecKey('prime256v1', 'P-256', 'ec256');
[$ec384, $ecJwk384, $l384] = ecKey('secp384r1', 'P-384', 'ec384');
[$ec521, $ecJwk521, $l521] = ecKey('secp521r1', 'P-521', 'ec521');
$jwks = [$rsaJwk, $rsaJwk2, $ecJwk256, $ecJwk384, $ecJwk521];
$secret = 'client-secret-of-at-least-32-bytes!!';

/* valid signatures */
foreach (['RS256', 'RS384', 'RS512'] as $alg) {
    $t = sign(['alg' => $alg, 'kid' => 'rsa1'], $claims, $rsa);
    check("{$alg} valid", Jwt::verify($t, $jwks, '')[1]['sub'] === 'user-1');
}
foreach ([['ES256', $ec256, 'ec256', $l256], ['ES384', $ec384, 'ec384', $l384], ['ES512', $ec521, 'ec521', $l521]] as [$alg, $k, $kid, $l]) {
    for ($i = 0; $i < 5; $i++) {
        /* several runs: leading zero bytes in r / s and coordinates */
        $t = sign(['alg' => $alg, 'kid' => $kid], $claims, $k, $l);
        check("{$alg} valid #{$i}", Jwt::verify($t, $jwks, '')[1]['sub'] === 'user-1');
    }
}
foreach (['HS256', 'HS384', 'HS512'] as $alg) {
    $t = sign(['alg' => $alg], $claims, $secret);
    check("{$alg} valid", Jwt::verify($t, $jwks, $secret)[1]['sub'] === 'user-1');
}
/* no kid: every key of the right type is tried */
$t = sign(['alg' => 'RS256'], $claims, $rsa2);
check('RS256 without kid, second key', Jwt::verify($t, $jwks, '')[1]['sub'] === 'user-1');

/* refused */
$good = sign(['alg' => 'RS256', 'kid' => 'rsa1'], $claims, $rsa);
[$h, $p, $s] = explode('.', $good);
throws('tampered payload', fn() => Jwt::verify($h . '.' . b64(json_encode(['sub' => 'root'] + $claims)) . '.' . $s, $jwks, ''), OIDCException::class, 'signature');
throws('tampered signature', fn() => Jwt::verify($h . '.' . $p . '.' . b64(str_repeat("\x01", 256)), $jwks, ''), OIDCException::class, 'signature');
throws('alg none', fn() => Jwt::verify(b64('{"alg":"none"}') . '.' . $p . '.', $jwks, ''), OIDCException::class, 'unsupported');
throws('alg None (case)', fn() => Jwt::verify(b64('{"alg":"None"}') . '.' . $p . '.', $jwks, ''), OIDCException::class, 'unsupported');
throws('alg missing', fn() => Jwt::verify(b64('{"typ":"JWT"}') . '.' . $p . '.' . $s, $jwks, ''), OIDCException::class, 'unsupported');
throws('alg PS256 (not supported)', fn() => Jwt::verify(b64('{"alg":"PS256"}') . '.' . $p . '.' . $s, $jwks, ''), OIDCException::class, 'unsupported');
throws('signed by another key, same kid', fn() => Jwt::verify(sign(['alg' => 'RS256', 'kid' => 'rsa1'], $claims, $rsa2), $jwks, ''), OIDCException::class, 'signature');
throws('unknown kid', fn() => Jwt::verify(sign(['alg' => 'RS256', 'kid' => 'nope'], $claims, $rsa), $jwks, ''), OIDCKeyException::class);
throws('empty JWKS', fn() => Jwt::verify($good, [], ''), OIDCKeyException::class);
/* key confusion: HS256 signed with the RSA public key PEM as secret, no client secret configured */
$pem = Jwt::jwkToPem($rsaJwk);
throws('HS256 with public key, no secret', fn() => Jwt::verify(sign(['alg' => 'HS256', 'kid' => 'rsa1'], $claims, $pem), $jwks, ''), OIDCException::class, 'client secret');
throws('HS256 with public key, secret set', fn() => Jwt::verify(sign(['alg' => 'HS256', 'kid' => 'rsa1'], $claims, $pem), $jwks, $secret), OIDCException::class, 'signature');
throws('HS256 wrong secret', fn() => Jwt::verify(sign(['alg' => 'HS256'], $claims, 'other'), $jwks, $secret), OIDCException::class, 'signature');
/* EC token checked against an RSA key with the same kid: no candidate */
$jwksMixed = [array_merge($rsaJwk, ['kid' => 'k'])];
throws('ES256 vs RSA key', fn() => Jwt::verify(sign(['alg' => 'ES256', 'kid' => 'k'], $claims, $ec256, $l256), $jwksMixed, ''), OIDCKeyException::class);
/* ES256 token, P-384 key with the same kid */
throws('ES256 vs P-384 key', fn() => Jwt::verify(sign(['alg' => 'ES256', 'kid' => 'ec384'], $claims, $ec256, $l256), $jwks, ''), OIDCKeyException::class);
/* key restricted to another use / alg */
throws('key use enc', fn() => Jwt::verify($good, [array_merge($rsaJwk, ['use' => 'enc'])], ''), OIDCKeyException::class);
throws('key alg RS512 for RS256 token', fn() => Jwt::verify($good, [array_merge($rsaJwk, ['alg' => 'RS512'])], ''), OIDCKeyException::class);
/* algorithm not announced by the provider */
throws('alg not announced', fn() => Jwt::verify($good, $jwks, '', ['ES256']), OIDCException::class, 'not announced');
check('alg announced', Jwt::verify($good, $jwks, '', ['RS256', 'ES256'])[1]['sub'] === 'user-1');
/* RSA key too short */
[$small, $smallJwk] = rsaKey(1024);
throws('RSA 1024 bits', fn() => Jwt::verify(sign(['alg' => 'RS256', 'kid' => 'rsa1'], $claims, $small), [$smallJwk], ''), OIDCException::class, 'signature');
/* malformed */
throws('two parts', fn() => Jwt::verify('a.b', $jwks, ''), OIDCException::class, 'malformed');
throws('JWE (5 parts)', fn() => Jwt::verify('a.b.c.d.e', $jwks, ''), OIDCException::class, 'encrypted');
throws('bad base64', fn() => Jwt::verify('a*.b.c', $jwks, ''), OIDCException::class, 'base64');
throws('header not JSON', fn() => Jwt::verify(b64('x') . '.' . $p . '.' . $s, $jwks, ''), OIDCException::class, 'malformed');
throws('payload is a list', fn() => Jwt::verify($h . '.' . b64('[1,2]') . '.' . $s, $jwks, ''), OIDCException::class, 'malformed');
throws('crit header', fn() => Jwt::verify(sign(['alg' => 'RS256', 'kid' => 'rsa1', 'crit' => ['exp']], $claims, $rsa), $jwks, ''), OIDCException::class, 'critical');
throws('huge token', fn() => Jwt::verify(str_repeat('a', 70000) . '.b.c', $jwks, ''), OIDCException::class, 'malformed');

/* claims */
$v = fn($c, $nonce = 'n0nce') => Jwt::validateClaims($c, $iss, 'opnsense', $nonce, $now);
check('claims valid', $v($claims)['sub'] === 'user-1');
check('aud array with azp', $v(['aud' => ['opnsense', 'other'], 'azp' => 'opnsense'] + $claims)['sub'] === 'user-1');
throws('issuer mismatch', fn() => $v(['iss' => $iss . '/'] + $claims), OIDCException::class, 'issuer');
throws('issuer missing', fn() => $v(array_diff_key($claims, ['iss' => 1])), OIDCException::class, 'issuer');
throws('audience mismatch', fn() => $v(['aud' => 'other'] + $claims), OIDCException::class, 'audience');
throws('audience as number', fn() => $v(['aud' => 5] + $claims), OIDCException::class, 'audience');
throws('aud array without azp', fn() => $v(['aud' => ['opnsense', 'other']] + $claims), OIDCException::class, 'azp');
throws('azp mismatch', fn() => $v(['azp' => 'other'] + $claims), OIDCException::class, 'azp');
throws('expired', fn() => $v(['exp' => $now - 61] + $claims), OIDCException::class, 'expired');
check('expired within leeway', $v(['exp' => $now - 30] + $claims)['sub'] === 'user-1');
throws('exp missing', fn() => $v(array_diff_key($claims, ['exp' => 1])), OIDCException::class, 'expired');
throws('exp string', fn() => $v(['exp' => 'never'] + $claims), OIDCException::class, 'expired');
throws('iat in the future', fn() => $v(['iat' => $now + 600] + $claims), OIDCException::class, 'future');
throws('iat missing', fn() => $v(array_diff_key($claims, ['iat' => 1])), OIDCException::class, 'future');
throws('nbf in the future', fn() => $v(['nbf' => $now + 600] + $claims), OIDCException::class, 'not valid yet');
throws('nonce mismatch', fn() => $v($claims, 'other'), OIDCException::class, 'nonce');
throws('nonce missing', fn() => $v(array_diff_key($claims, ['nonce' => 1])), OIDCException::class, 'nonce');
throws('nonce not a string', fn() => $v(['nonce' => ['n0nce']] + $claims), OIDCException::class, 'nonce');
throws('sub missing', fn() => $v(array_diff_key($claims, ['sub' => 1])), OIDCException::class, 'subject');
throws('sub empty', fn() => $v(['sub' => ''] + $claims), OIDCException::class, 'subject');

/* JWK -> PEM round trip */
foreach ([[$rsaJwk, $rsa], [$ecJwk256, $ec256], [$ecJwk384, $ec384], [$ecJwk521, $ec521]] as [$jwk, $key]) {
    $pub = openssl_pkey_get_details($key)['key'];
    $mine = openssl_pkey_get_details(openssl_pkey_get_public(Jwt::jwkToPem($jwk)))['key'];
    check("PEM of {$jwk['kty']} {$jwk['kid']}", $pub === $mine);
}
throws('EC bad coordinate length', fn() => Jwt::jwkToPem(['kty' => 'EC', 'crv' => 'P-256', 'x' => b64('x'), 'y' => b64('y')]), OIDCException::class, 'EC');
throws('unknown curve', fn() => Jwt::jwkToPem(['kty' => 'EC', 'crv' => 'secp256k1', 'x' => 'a', 'y' => 'b']), OIDCException::class, 'EC');
throws('oct key', fn() => Jwt::jwkToPem(['kty' => 'oct', 'k' => 'a']), OIDCException::class, 'unsupported');

echo ($count - $failures) . "/{$count} tests passed\n";
exit($failures ? 1 : 0);
