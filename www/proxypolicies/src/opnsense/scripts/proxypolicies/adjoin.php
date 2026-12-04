#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: join the firewall to Active Directory as a computer account (msktutil), so that Squid uses the
 * keytab of that computer account instead of a keytab created by hand for a service account.
 *
 *   adjoin.php join <request file>    create (or update) the computer account and its keytab
 *   adjoin.php leave <request file>   delete the computer account from AD, remove the keytab
 *   adjoin.php rotate [now]           change the computer password when due (msktutil auto-update, daily cron),
 *                                     or now (msktutil update)
 *   adjoin.php status                 joined computer, keytab principals
 *
 * The request file (JSON {"user": ..., "password": ..., "fr": answer in French}) is written by the GUI with mode 600 in REQ_DIR; it is read
 * and deleted at once. The password only goes to kinit through a pipe: never on a command line, in a log or a file
 * that stays. Prints JSON {status: ok|failed, message, steps: [{ok, text, detail}]}.
 *
 * Service principals: HTTP/<name> for every DNS name of the explicit proxy (Objects > Addresses, or the name given
 * to the interface address); the computer's dNSHostName is the first of them.
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Core\Config;
use OPNsense\ProxyPolicies\Generator;
use OPNsense\ProxyPolicies\L10n;
use OPNsense\ProxyPolicies\ProxyPolicies;

const REQ_DIR = '/var/proxypolicies/adjoin';
const STATE = '/var/proxypolicies/adjoin.json';
const MSKTUTIL = '/usr/local/sbin/msktutil';
// set when the computer password changed, removed once Squid was reloaded with the new keytab
const RELOAD_FLAG = '/var/proxypolicies/keytab.reload';

$steps = [];

function finish($ok, $message = '')
{
    global $steps;
    echo json_encode(['status' => $ok ? 'ok' : 'failed', 'message' => $message, 'steps' => $steps]) . "\n";
    exit(0);
}

function step($ok, $text, $detail = '')
{
    global $steps;
    $steps[] = ['ok' => (bool)$ok, 'text' => $text, 'detail' => $detail];
    return $ok;
}

/** run a command, optional stdin, @return [rc, output (last lines)] */
function run(array $env, $cmd, $stdin = null, $lines = 12)
{
    $pipes = [];
    $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
    if (!is_resource($proc)) {
        return [127, 'cannot start ' . $cmd];
    }
    if ($stdin !== null) {
        fwrite($pipes[0], $stdin);
    }
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    $out = implode("\n", array_slice(array_filter(explode("\n", trim($out))), -$lines));
    return [$rc, $out];
}

/** read and delete the request file written by the GUI */
function request($path)
{
    $real = realpath((string)$path);
    if ($real === false || dirname($real) !== REQ_DIR || !is_file($real)) {
        finish(false, 'invalid request');
    }
    $req = json_decode((string)file_get_contents($real), true);
    @unlink($real);
    if (is_array($req) && isset($req['fr'])) {
        L10n::setFrench($req['fr']);
    }
    if (!is_array($req) || empty($req['user']) || !isset($req['password']) || $req['password'] === '') {
        finish(false, L10n::t('Enter the user name and the password.'));
    }
    return $req;
}

/** "DOMAIN\user", "user@domain" or "user" -> "user@REALM" */
function principal($user, $realm)
{
    $user = trim((string)$user);
    if (strpos($user, '\\') !== false) {
        $user = substr($user, strrpos($user, '\\') + 1);
    }
    if (strpos($user, '@') !== false) {
        $user = substr($user, 0, strpos($user, '@'));
    }
    // first character: never "-" (the name is an argument of kinit)
    return preg_match('/^[A-Za-z0-9_][A-Za-z0-9._$-]{0,103}$/D', $user) ? "{$user}@{$realm}" : null;
}

/** settings of the join: realm, kdcs, computer name, OU, DNS names of the explicit proxy */
function settings()
{
    $mdl = new ProxyPolicies();
    $ad = Generator::context()['ad'];
    $computer = strtoupper(trim((string)$mdl->auth->join_computer));
    if ($computer === '') {
        // default: the firewall host name (NetBIOS name: 15 characters)
        $host = (string)(Config::getInstance()->object()->system->hostname ?? 'opnsense');
        $computer = strtoupper(substr(preg_replace('/[^A-Za-z0-9-]/', '', $host), 0, 15));
    }
    $names = [];
    foreach ($mdl->explicitEndpoints() as $ep) {
        if ($ep !== null && filter_var($ep['host'], FILTER_VALIDATE_IP) === false) {
            $names[strtolower($ep['host'])] = true;
        }
    }
    return ['realm' => $ad['realm'], 'kdcs' => $ad['kdcs'], 'computer' => $computer,
        'ou' => trim((string)$mdl->auth->join_ou), 'names' => array_keys($names),
        'rotate' => (string)$mdl->auth->join_rotate == '1'];
}

/** domain controller: the first one of the settings, else the first of the DNS SRV records of the domain */
function find_dc(array $s)
{
    if (!empty($s['kdcs'])) {
        return $s['kdcs'][0];
    }
    $srv = @dns_get_record('_ldap._tcp.dc._msdcs.' . strtolower($s['realm']), DNS_SRV) ?: [];
    usort($srv, function ($a, $b) {
        return [$a['pri'], -$a['weight']] <=> [$b['pri'], -$b['weight']];
    });
    return !empty($srv) ? rtrim($srv[0]['target'], '.') : null;
}

/** private working directory: krb5.conf of the realm, credential cache; @return [dir, env] */
function workdir(array &$s)
{
    $s['dc'] = find_dc($s);
    if ($s['dc'] === null) {
        step(false, L10n::t('No domain controller found: enter one in the settings, or check that the firewall resolves the domain (DNS).'));
        finish(false);
    }
    $dir = sys_get_temp_dir() . '/proxypolicies-adjoin-' . bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    // every step talks to the same domain controller (a new password is not on the others before replication)
    file_put_contents("{$dir}/krb5.conf", Generator::krb5Conf(['realm' => $s['realm'], 'kdcs' => [$s['dc']]]));
    $env = ['PATH' => '/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin', 'KRB5_CONFIG' => "{$dir}/krb5.conf",
        'KRB5CCNAME' => "FILE:{$dir}/cc", 'LDAPSASL_NOCANON' => 'on', 'HOME' => $dir];
    register_shutdown_function(function () use ($dir) {
        exec('/bin/rm -rf ' . escapeshellarg($dir));
    });
    return [$dir, $env];
}

function server_args(array $s)
{
    return ' --server ' . escapeshellarg($s['dc']);
}

/** ticket of the user (password through stdin) */
function user_ticket(array $env, array $s, array $req)
{
    $princ = principal($req['user'], $s['realm']);
    if ($princ === null) {
        step(false, L10n::t('Invalid user name.'));
        finish(false);
    }
    list($rc, $out) = run($env, '/usr/bin/timeout 30 /usr/local/bin/kinit ' . escapeshellarg($princ), $req['password'] . "\n");
    // never return what kinit printed about the password prompt
    $out = preg_replace('/^Password for .*$/m', '', $out);
    if (!step($rc == 0, $rc == 0 ? sprintf(L10n::t('Signed in to Active Directory as %s.'), $princ)
        : L10n::t('Sign-in to Active Directory failed: check the user name, the password, the realm and the time of the firewall.'),
        $rc == 0 ? '' : trim($out))) {
        finish(false);
    }
}

/** LDAP search through Kerberos (ticket of the user) on the domain controller in use; @return sAMAccountName list */
function ldap_accounts(array $env, array $s, $filter)
{
    $base = 'DC=' . implode(',DC=', explode('.', strtolower($s['realm'])));
    list($rc, $out) = run($env, '/usr/bin/timeout 30 /usr/local/bin/ldapsearch -LLL -Q -Y GSSAPI -H ' . escapeshellarg('ldap://' . $s['dc'])
        . ' -b ' . escapeshellarg($base) . ' ' . escapeshellarg($filter) . ' sAMAccountName', null, 40);
    if ($rc != 0) {
        step(false, L10n::t('Could not search Active Directory (LDAP through Kerberos).'), $out);
        finish(false);
    }
    preg_match_all('/^sAMAccountName: (.+)$/mi', $out, $m);
    return array_map('trim', $m[1]);
}

/**
 * Before creating anything: the computer name must not be an account of another machine (msktutil would take it
 * over and break that machine, e.g. two firewalls named "OPNsense"), and the HTTP/<name> service principals must
 * not belong to another account (one SPN = one account in AD).
 */
function preflight(array $env, array $s)
{
    $state = is_readable(STATE) ? (json_decode(file_get_contents(STATE), true) ?: []) : [];
    $mine = strcasecmp($state['computer'] ?? '', $s['computer']) == 0;
    if (!empty(ldap_accounts($env, $s, '(sAMAccountName=' . ldap_value($s['computer']) . '$)')) && !$mine) {
        step(false, sprintf(L10n::t('A computer account %s already exists in Active Directory and was not created by this firewall: choose another computer name (Settings), or delete that account first if it is an old one of this firewall.'), $s['computer']));
        finish(false);
    }
    $conflicts = [];
    foreach ($s['names'] as $name) {
        foreach (ldap_accounts($env, $s, '(servicePrincipalName=HTTP/' . ldap_value($name) . ')') as $owner) {
            if (strcasecmp($owner, $s['computer'] . '$') != 0) {
                // a ready-to-paste command only for plain account names (an AD name may contain "$(", which
                // PowerShell would run); otherwise the account is shown as data, quoted, without a command
                $conflicts[] = preg_match('/^[A-Za-z0-9._-]{1,64}\$?$/', $owner)
                    ? "setspn -D HTTP/{$name} {$owner}"
                    : "HTTP/{$name}: account " . json_encode($owner, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            }
        }
    }
    if (!empty($conflicts)) {
        step(false, L10n::t('These service names already belong to another account in Active Directory (a service name can only belong to one account). Remove them from that account first: run the command below on a domain controller (PowerShell or command prompt, as a domain administrator), then join again.'),
            implode("\n", $conflicts));
        finish(false);
    }
    step(true, sprintf(L10n::t('Computer name %s and service names are free in Active Directory (domain controller %s).'), $s['computer'], $s['dc']),
        implode("\n", array_map(function ($n) {
            return "HTTP/{$n}";
        }, $s['names'])));
}

/** install a keytab for Squid (640 root:squid, atomic: copied next to the final file first, never readable by others) */
function install_keytab($file)
{
    $new = Generator::KEYTAB . '.new';
    $umask = umask(0077);
    @unlink($new);
    $ok = copy($file, $new);
    umask($umask);
    if (!$ok) {
        @unlink($new);
        return false;
    }
    chmod($new, 0640);
    @chgrp($new, 'squid');
    @unlink($file);
    return rename($new, Generator::KEYTAB);
}

/** value inside an LDAP search filter (RFC 4515) */
function ldap_value($value)
{
    return preg_replace_callback('/[\\\\*()\\x00]/', function ($m) {
        return sprintf('\\%02x', ord($m[0]));
    }, (string)$value);
}

/** the new keytab works: ticket of the computer account, keys of HTTP/<name> = those in AD (retried: replication) */
function verify(array $env, array $s, $keytab)
{
    $princ = $s['computer'] . '$@' . $s['realm'];
    $out = '';
    for ($i = 0; $i < 6; $i++) {
        list($rc, $out) = run($env, '/usr/bin/timeout 20 /usr/local/bin/kinit -k -t ' . escapeshellarg($keytab) . ' ' . escapeshellarg($princ));
        if ($rc == 0) {
            list($rc, $out) = run($env, '/usr/bin/timeout 20 /usr/local/bin/kvno -k ' . escapeshellarg($keytab) . ' '
                . escapeshellarg('HTTP/' . $s['names'][0] . '@' . $s['realm']));
            if ($rc == 0 && strpos($out, 'keytab entry valid') !== false) {
                return step(true, L10n::t('The new keytab works (ticket of the computer account, keys of the service checked).'));
            }
        }
        sleep(5);
    }
    return step(false, L10n::t('The new keytab does not work yet (replication between domain controllers?): the previous keytab is kept, try again in a minute.'), $out);
}

$mode = $argv[1] ?? '';
if (!is_executable(MSKTUTIL) && $mode !== 'status') {
    finish(false, L10n::t('msktutil is not installed (it comes with the package): reinstall the plugin.'));
}
$s = settings();

switch ($mode) {
    case 'status':
        $state = is_readable(STATE) ? (json_decode(file_get_contents(STATE), true) ?: []) : [];
        echo json_encode(['status' => 'ok', 'joined' => !empty($state['computer']) && is_file(Generator::KEYTAB), 'state' => $state,
            'computer' => $s['computer'], 'names' => $s['names'], 'realm' => $s['realm'],
            'msktutil' => is_executable(MSKTUTIL)]) . "\n";
        exit(0);

    case 'join':
        $req = request($argv[2] ?? '');
        if ($s['realm'] === '') {
            step(false, L10n::t('Set the Active Directory realm and save.'));
            finish(false);
        }
        if (empty($s['names'])) {
            step(false, L10n::t('The explicit proxy has no DNS name: use a shared address with a DNS name (Objects > Explicit proxy addresses) in the networks set to Active Directory. Kerberos needs the name the clients use.'));
            finish(false);
        }
        list($dir, $env) = workdir($s);
        user_ticket($env, $s, $req);
        unset($req);
        preflight($env, $s);
        $keytab = "{$dir}/new.keytab";
        $cmd = MSKTUTIL . ' create --user-creds-only --no-reverse-lookups --realm ' . escapeshellarg($s['realm'])
            . server_args($s) . ' --computer-name ' . escapeshellarg($s['computer'])
            . ' --hostname ' . escapeshellarg($s['names'][0]) . ' --keytab ' . escapeshellarg($keytab)
            . ' --enctypes 0x18 --description ' . escapeshellarg('OPNsense Proxy Policies (Squid Kerberos authentication)');
        foreach ($s['names'] as $name) {
            $cmd .= ' --service ' . escapeshellarg('HTTP/' . $name);
        }
        if ($s['ou'] !== '') {
            $cmd .= ' --base ' . escapeshellarg($s['ou']);
        }
        list($rc, $out) = run($env, '/usr/bin/timeout 150 ' . $cmd, null, 20);
        if (!step($rc == 0 && is_file($keytab), $rc == 0 ? sprintf(L10n::t('Computer account %s created or updated in Active Directory, keytab written.'), $s['computer'])
            : L10n::t('msktutil could not create the computer account (rights of the user, organizational unit, domain controller?).'), $out)) {
            finish(false);
        }
        if (!verify($env, $s, $keytab)) {
            finish(false);
        }
        install_keytab($keytab);
        file_put_contents(STATE, json_encode(['computer' => $s['computer'], 'realm' => $s['realm'], 'names' => $s['names'],
            'joined' => date('Y-m-d H:i'), 'rotated' => date('Y-m-d H:i')]));
        step(true, L10n::t('Keytab installed: click Apply (Squid uses it after a reload).'));
        finish(true);
        // no break: finish() exits

    case 'leave':
        $req = request($argv[2] ?? '');
        $state = is_readable(STATE) ? (json_decode(file_get_contents(STATE), true) ?: []) : [];
        $computer = $state['computer'] ?? $s['computer'];
        list($dir, $env) = workdir($s);
        user_ticket($env, $s, $req);
        unset($req);
        list($rc, $out) = run($env, '/usr/bin/timeout 120 ' . MSKTUTIL . ' delete --user-creds-only --no-reverse-lookups --realm '
            . escapeshellarg($s['realm']) . server_args($s) . ' --computer-name ' . escapeshellarg($computer), null, 20);
        if (!step($rc == 0, $rc == 0 ? sprintf(L10n::t('Computer account %s deleted from Active Directory.'), $computer)
            : L10n::t('msktutil could not delete the computer account.'), $out)) {
            finish(false);
        }
        @unlink(Generator::KEYTAB);
        @unlink(STATE);
        step(true, L10n::t('Keytab removed: click Apply.'));
        finish(true);
        // no break: finish() exits

    case 'rotate':
        $state = is_readable(STATE) ? (json_decode(file_get_contents(STATE), true) ?: []) : [];
        if (empty($state['computer']) || !is_file(Generator::KEYTAB) || !$s['rotate']) {
            finish(true, 'nothing to do');
        }
        list($dir, $env) = workdir($s);
        $env['KRB5_KTNAME'] = 'FILE:' . Generator::KEYTAB;
        $before = @md5_file(Generator::KEYTAB);
        // msktutil rewrites the keytab in place and keeps the previous keys (tickets issued before stay valid)
        $verb = ($argv[2] ?? '') === 'now' ? 'update' : 'auto-update';
        list($rc, $out) = run($env, '/usr/bin/timeout 120 ' . MSKTUTIL . ' ' . $verb . ' --no-reverse-lookups --realm '
            . escapeshellarg($s['realm']) . server_args($s) . ' --computer-name ' . escapeshellarg($state['computer'])
            // the dNSHostName set at join time (the proxy name); without it msktutil uses the firewall host name
            . ' --hostname ' . escapeshellarg($state['names'][0] ?? ($s['names'][0] ?? 'localhost'))
            . ' --keytab ' . escapeshellarg(Generator::KEYTAB)
            // without it, msktutil update resets msDS-supportedEncryptionTypes to its default (RC4 back): AES only
            . ' --enctypes 0x18', null, 20);
        chmod(Generator::KEYTAB, 0640);
        @chgrp(Generator::KEYTAB, 'squid');
        clearstatcache(true, Generator::KEYTAB);
        if ($rc == 0) {
            if ($before !== @md5_file(Generator::KEYTAB)) {
                $state['rotated'] = date('Y-m-d H:i');
                file_put_contents(STATE, json_encode($state));
                // new password: the Kerberos helpers of Squid keep the old keytab in memory until a reload
                touch(RELOAD_FLAG);
                syslog(LOG_NOTICE, 'proxypolicies: computer account password changed');
            }
            syslog(LOG_NOTICE, 'proxypolicies: computer account password check done');
        } else {
            syslog(LOG_ERR, 'proxypolicies: computer account password change failed: ' . str_replace("\n", ' | ', $out));
        }
        // Reload Squid for the new keytab: now, or again on the next run when an earlier reload failed. Only the
        // keytab changed: nothing is generated here (the saved settings may hold changes that were never applied).
        if (is_file(RELOAD_FLAG)) {
            list($rrc, $rout) = run($env, '/usr/local/sbin/configctl proxy reload');
            if ($rrc == 0 && stripos($rout, 'error') === false && stripos($rout, 'failed') === false) {
                // record the new keytab stamp where the last Apply left one, so that the GUI shows no pending change
                $lock = Generator::lock();
                clearstatcache(true, Generator::KEYTAB);
                $stamp = filemtime(Generator::KEYTAB) . ' ' . filesize(Generator::KEYTAB) . "\n";
                $file = Generator::LIST_DIR . '/keytab.stamp';
                $applied = ProxyPolicies::applied();
                // only when the last Apply already used a keytab ("none": a keytab that still waits for Apply)
                if (is_file($file) && trim((string)file_get_contents($file)) !== 'none' && $applied !== null) {
                    Generator::writeFile($file, $stamp);
                    $applied['keytab'] = $stamp;
                    Generator::writeFile(ProxyPolicies::APPLIED, json_encode($applied));
                }
                Generator::unlock($lock);
                @unlink(RELOAD_FLAG);
                syslog(LOG_NOTICE, 'proxypolicies: Squid reloaded with the new keytab');
            } else {
                syslog(LOG_ERR, 'proxypolicies: Squid reload for the new keytab failed (retried on the next check): '
                    . str_replace("\n", ' | ', $rout));
            }
        }
        step($rc == 0, 'msktutil ' . $verb, $out);
        finish($rc == 0);
        // no break: finish() exits

    default:
        echo "usage: adjoin.php join|leave <request file> | rotate [now] | status\n";
        exit(1);
}
