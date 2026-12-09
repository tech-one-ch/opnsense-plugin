<?php

/*
 * OIDC Login: unit tests of the ID token verification (Jwt.php) and of the user mapping rules (Rules.php). Plain PHP with openssl, no OPNsense needed.
 * Usage: php security/oidclogin/tests/run.php   (exit code 1 when a test fails)
 */

namespace OPNsense\OIDCLogin;

$dir = __DIR__ . '/../src/opnsense/mvc/app/models/OPNsense/OIDCLogin/';
require_once $dir . 'OIDCException.php';
require_once $dir . 'OIDCKeyException.php';
require_once $dir . 'Jwt.php';
require_once $dir . 'Rules.php';

$failures = 0;
$count = 0;

/* verify with every algorithm allowed, unless the test gives the list */
function jv($t, $jwks, $secret, $allowed = null)
{
    return Jwt::verify($t, $jwks, $secret, $allowed ?? Jwt::supportedAlgorithms());
}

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
$secret = str_repeat('client-secret-0123456789-', 3); // 75 bytes: long enough for HS512

/* valid signatures */
foreach (['RS256', 'RS384', 'RS512'] as $alg) {
    $t = sign(['alg' => $alg, 'kid' => 'rsa1'], $claims, $rsa);
    check("{$alg} valid", jv($t, $jwks, '')[1]['sub'] === 'user-1');
}
foreach ([['ES256', $ec256, 'ec256', $l256], ['ES384', $ec384, 'ec384', $l384], ['ES512', $ec521, 'ec521', $l521]] as [$alg, $k, $kid, $l]) {
    for ($i = 0; $i < 5; $i++) {
        /* several runs: leading zero bytes in r / s and coordinates */
        $t = sign(['alg' => $alg, 'kid' => $kid], $claims, $k, $l);
        check("{$alg} valid #{$i}", jv($t, $jwks, '')[1]['sub'] === 'user-1');
    }
}
foreach (['HS256', 'HS384', 'HS512'] as $alg) {
    $t = sign(['alg' => $alg], $claims, $secret);
    check("{$alg} valid", jv($t, $jwks, $secret)[1]['sub'] === 'user-1');
}
/* no kid: every key of the right type is tried */
$t = sign(['alg' => 'RS256'], $claims, $rsa2);
check('RS256 without kid, second key', jv($t, $jwks, '')[1]['sub'] === 'user-1');

/* refused */
$good = sign(['alg' => 'RS256', 'kid' => 'rsa1'], $claims, $rsa);
[$h, $p, $s] = explode('.', $good);
throws('tampered payload', fn() => jv($h . '.' . b64(json_encode(['sub' => 'root'] + $claims)) . '.' . $s, $jwks, ''), OIDCException::class, 'signature');
throws('tampered signature', fn() => jv($h . '.' . $p . '.' . b64(str_repeat("\x01", 256)), $jwks, ''), OIDCException::class, 'signature');
throws('alg none', fn() => jv(b64('{"alg":"none"}') . '.' . $p . '.', $jwks, ''), OIDCException::class, 'unsupported');
throws('alg None (case)', fn() => jv(b64('{"alg":"None"}') . '.' . $p . '.', $jwks, ''), OIDCException::class, 'unsupported');
throws('alg missing', fn() => jv(b64('{"typ":"JWT"}') . '.' . $p . '.' . $s, $jwks, ''), OIDCException::class, 'unsupported');
throws('alg PS256 (not supported)', fn() => jv(b64('{"alg":"PS256"}') . '.' . $p . '.' . $s, $jwks, ''), OIDCException::class, 'unsupported');
throws('signed by another key, same kid', fn() => jv(sign(['alg' => 'RS256', 'kid' => 'rsa1'], $claims, $rsa2), $jwks, ''), OIDCException::class, 'signature');
throws('unknown kid', fn() => jv(sign(['alg' => 'RS256', 'kid' => 'nope'], $claims, $rsa), $jwks, ''), OIDCKeyException::class);
throws('empty JWKS', fn() => jv($good, [], ''), OIDCKeyException::class);
/* key confusion: HS256 signed with the RSA public key PEM as secret, no client secret configured */
$pem = Jwt::jwkToPem($rsaJwk);
throws('HS256 with public key, no secret', fn() => jv(sign(['alg' => 'HS256', 'kid' => 'rsa1'], $claims, $pem), $jwks, ''), OIDCException::class, 'client secret');
throws('HS256 with public key, secret set', fn() => jv(sign(['alg' => 'HS256', 'kid' => 'rsa1'], $claims, $pem), $jwks, $secret), OIDCException::class, 'signature');
throws('HS256 wrong secret', fn() => jv(sign(['alg' => 'HS256'], $claims, 'other'), $jwks, $secret), OIDCException::class, 'signature');
/* EC token checked against an RSA key with the same kid: no candidate */
$jwksMixed = [array_merge($rsaJwk, ['kid' => 'k'])];
throws('ES256 vs RSA key', fn() => jv(sign(['alg' => 'ES256', 'kid' => 'k'], $claims, $ec256, $l256), $jwksMixed, ''), OIDCKeyException::class);
/* ES256 token, P-384 key with the same kid */
throws('ES256 vs P-384 key', fn() => jv(sign(['alg' => 'ES256', 'kid' => 'ec384'], $claims, $ec256, $l256), $jwks, ''), OIDCKeyException::class);
/* key restricted to another use / alg */
throws('key use enc', fn() => jv($good, [array_merge($rsaJwk, ['use' => 'enc'])], ''), OIDCKeyException::class);
throws('key alg RS512 for RS256 token', fn() => jv($good, [array_merge($rsaJwk, ['alg' => 'RS512'])], ''), OIDCKeyException::class);
/* algorithm not announced by the provider */
throws('alg not announced', fn() => jv($good, $jwks, '', ['ES256']), OIDCException::class, 'not allowed');
check('alg announced', jv($good, $jwks, '', ['RS256', 'ES256'])[1]['sub'] === 'user-1');
/* RSA key too short */
[$small, $smallJwk] = rsaKey(1024);
throws('RSA 1024 bits', fn() => jv(sign(['alg' => 'RS256', 'kid' => 'rsa1'], $claims, $small), [$smallJwk], ''), OIDCException::class, 'signature');
/* malformed */
throws('two parts', fn() => jv('a.b', $jwks, ''), OIDCException::class, 'malformed');
throws('JWE (5 parts)', fn() => jv('a.b.c.d.e', $jwks, ''), OIDCException::class, 'encrypted');
throws('bad base64', fn() => jv('a*.b.c', $jwks, ''), OIDCException::class, 'base64');
throws('header not JSON', fn() => jv(b64('x') . '.' . $p . '.' . $s, $jwks, ''), OIDCException::class, 'malformed');
throws('payload is a list', fn() => jv($h . '.' . b64('[1,2]') . '.' . $s, $jwks, ''), OIDCException::class, 'malformed');
throws('crit header', fn() => jv(sign(['alg' => 'RS256', 'kid' => 'rsa1', 'crit' => ['exp']], $claims, $rsa), $jwks, ''), OIDCException::class, 'critical');
throws('huge token', fn() => jv(str_repeat('a', 70000) . '.b.c', $jwks, ''), OIDCException::class, 'malformed');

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

/* review fixes: algorithm list required, HMAC key length, key_ops, NumericDate, RSA exponent, malformed crv */
throws('no algorithm allowed', fn() => jv($good, $jwks, '', []), OIDCException::class, 'not allowed');
check('asymmetric algorithms only', !in_array('HS256', Jwt::asymmetricAlgorithms(), true) && in_array('ES512', Jwt::asymmetricAlgorithms(), true));
throws('HS256 short secret', fn() => jv(sign(['alg' => 'HS256'], $claims, 'short'), $jwks, 'short'), OIDCException::class, 'at least 32 bytes');
throws('key_ops without verify', fn() => jv($good, [array_merge($rsaJwk, ['key_ops' => ['encrypt']])], ''), OIDCKeyException::class);
check('key_ops verify', jv($good, [array_merge($rsaJwk, ['key_ops' => ['verify']])], '')[1]['sub'] === 'user-1');
throws('exp INF', fn() => $v(['exp' => INF] + $claims), OIDCException::class, 'expired');
throws('exp numeric string', fn() => $v(['exp' => (string)($now + 300)] + $claims), OIDCException::class, 'expired');
throws('iat -INF', fn() => $v(['iat' => -INF] + $claims), OIDCException::class, 'future');
throws('RSA e=1', fn() => Jwt::jwkToPem(array_merge($rsaJwk, ['e' => b64("\x01")])), OIDCException::class, 'exponent');
throws('RSA even e', fn() => Jwt::jwkToPem(array_merge($rsaJwk, ['e' => b64("\x01\x00\x00")])), OIDCException::class, 'exponent');
[$k2041] = rsaKey(2048);
$d = openssl_pkey_get_details($k2041)['rsa'];
throws('RSA 2041 bits', fn() => Jwt::jwkToPem(['kty' => 'RSA', 'n' => b64("\x01" . substr($d['n'], 1)), 'e' => b64($d['e'])]), OIDCException::class, '2048');
throws('EC crv array', fn() => jv(sign(['alg' => 'ES256', 'kid' => 'x'], $claims, $ec256, $l256), [['kty' => 'EC', 'kid' => 'x', 'crv' => ['P-256'], 'x' => 'a', 'y' => 'b']], ''), OIDCKeyException::class);

/* a wrong signature is a key problem too (key replaced under the same kid): the caller fetches the keys again */
throws('wrong key, same kid', fn() => jv(sign(['alg' => 'RS256', 'kid' => 'rsa1'], $claims, rsaKey()[0]), $jwks, ''), OIDCKeyException::class, 'invalid token signature');

/* user mapping rules */
check('subject ok', Rules::validSubject('auth0|abc-123'));
check('subject with final line break', !Rules::validSubject("abc\n"));
check('subject with space', !Rules::validSubject('a b'));
check('subject empty', !Rules::validSubject(''));
check('subject 256 characters', !Rules::validSubject(str_repeat('a', 256)));
check('subject not a string', !Rules::validSubject(['a']));
check('user name ok', Rules::validUsername('alice.b-c_d'));
check('user name e-mail ok', Rules::validUsername('alice+fw@example.org'));
check('user name with final line break', !Rules::validUsername("alice\n"));
check('user name e-mail with final line break', !Rules::validUsername("alice@example.org\n"));
check('user name 33 characters', !Rules::validUsername(str_repeat('a', 33)));
check('user name with space', !Rules::validUsername('alice b'));
check('user name not a string', !Rules::validUsername(null));
check('exact groups', Rules::exactGroups(['admins', 'Admins', 'ADMINS', 'x', 5, 'fw'], ['admins', 'fw', 'other']) === ['admins', 'fw']);
check('exact groups, other case only', Rules::exactGroups(['ADMINS'], ['admins']) === []);
check('exact groups, no duplicates', Rules::exactGroups(['fw', 'fw'], ['fw']) === ['fw']);
$grp = ['admins' => ['0', '2000', '2002'], 'fw-users' => ['2000'], 'Readers' => ['2000'], 'other' => ['2001'], 'empty' => []];
check('foreign groups of a new user', Rules::foreignGroups($grp, '2000', ['fw-users']) === ['admins', 'Readers']);
check('foreign groups, kept without the case', Rules::foreignGroups($grp, '2000', ['FW-Users', 'readers', 'ADMINS']) === []);
check('foreign groups, not a member', Rules::foreignGroups($grp, '2003', []) === []);
check('foreign groups, id as a number', Rules::foreignGroups(['admins' => [0, 2000]], 2000, []) === ['admins']);
check('foreign groups, no partial id', Rules::foreignGroups(['admins' => ['20000', '200']], '2000', []) === []);
check('binding state ok', Rules::bindingState('u-1', 'u-1') === 'ok');
check('binding state pending', Rules::bindingState('', 'u-1') === 'pending' && Rules::bindingState('', null) === 'pending');
check('binding state orphan (user deleted)', Rules::bindingState('u-1', null) === 'orphan');
check('binding state orphan (user recreated)', Rules::bindingState('u-1', 'u-2') === 'orphan');

echo ($count - $failures) . "/{$count} tests passed\n";
exit($failures ? 1 : 0);
