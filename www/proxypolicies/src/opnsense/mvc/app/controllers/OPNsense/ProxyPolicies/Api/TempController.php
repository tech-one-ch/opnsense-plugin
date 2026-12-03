<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\ProxyPolicies\Generator;
use OPNsense\ProxyPolicies\L10n;
use OPNsense\ProxyPolicies\ProxyPolicies;

/**
 * Temporary access grants: written to /var/proxypolicies/grants.json, checked by the Squid helper temp_check.py
 * (external ACL "sacl_temp", answers cached 10 s): a grant works and expires without Apply.
 * Same file format, lock and atomic write as scripts/proxypolicies/temp.php.
 */
class TempController extends ApiControllerBase
{
    const GRANTS = '/var/proxypolicies/grants.json';
    const LOCK = '/var/run/proxypolicies_temp.lock';
    const MAX_GRANTS = 1000;

    private static function readGrants()
    {
        if (!is_readable(self::GRANTS)) {
            return [];
        }
        $data = json_decode((string)file_get_contents(self::GRANTS), true);
        return is_array($data) ? array_values(array_filter($data, 'is_array')) : [];
    }

    /**
     * Atomic write (temp file + rename): the helper never reads a partial file. File 644, directory 755
     * (the helper runs as the squid user).
     */
    private static function writeGrants(array $grants)
    {
        $dir = dirname(self::GRANTS);
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        @chmod($dir, 0755);
        $tmp = self::GRANTS . '.tmp' . getmypid();
        if (@file_put_contents($tmp, json_encode(array_values($grants), JSON_PRETTY_PRINT)) === false) {
            return false;
        }
        @chmod($tmp, 0644);
        return @rename($tmp, self::GRANTS);
    }

    /**
     * Run $fn(grants) -> grants|null under the lock, expired grants removed; write when it returns an array.
     */
    private static function update(callable $fn)
    {
        $lock = @fopen(self::LOCK, 'c');
        if ($lock !== false) {
            flock($lock, LOCK_EX);
        }
        $now = time();
        $grants = array_values(array_filter(self::readGrants(), function ($g) use ($now) {
            return (int)($g['expires'] ?? 0) > $now;
        }));
        $new = $fn($grants);
        $ok = $new === null || self::writeGrants($new);
        if ($lock !== false) {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return $ok;
    }

    /**
     * Who: an IPv4 address, or an Active Directory user name (user@REALM -> user), lower case. null = invalid.
     */
    public static function normaliseWho($who)
    {
        $who = trim((string)$who);
        if (filter_var($who, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $who;
        }
        if (preg_match('/^[0-9.\/]+$/', $who)) {
            // looks like an address, but is not a valid IPv4 address (no networks either)
            return null;
        }
        $who = strtolower($who);
        if (strpos($who, '@') !== false) {
            $who = explode('@', $who, 2)[0];
        }
        return preg_match('/^[a-z0-9._$-]{1,64}$/', $who) ? $who : null;
    }

    /**
     * Target: "*" (any destination) or a domain ("x.com" = exactly, ".x.com" = with subdomains). null = invalid.
     */
    public static function normaliseTarget($target)
    {
        $target = strtolower(trim((string)$target));
        if ($target === '*') {
            return '*';
        }
        $target = rtrim($target, '.');
        if ($target !== '' && preg_match('/[^\x00-\x7f]/', $target)) {
            $target = Generator::idnToAscii($target);
        }
        if ($target === '' || strlen($target) > 253 || !preg_match(Generator::DOMAIN_RE, $target)
            || strpos(ltrim($target, '.'), '.') === false || filter_var(ltrim($target, '.'), FILTER_VALIDATE_IP)) {
            return null;
        }
        return $target;
    }

    /**
     * GET temp/search: active grants, soonest expiry first. expires / created = "Y-m-d H:i", remaining = minutes.
     */
    public function searchAction()
    {
        $now = time();
        $rows = [];
        foreach (self::readGrants() as $g) {
            $exp = (int)($g['expires'] ?? 0);
            if ($exp <= $now) {
                continue;
            }
            $rows[] = [
                'id' => preg_match('/^[a-f0-9]{1,32}$/', (string)($g['id'] ?? '')) ? (string)$g['id'] : '',
                'who' => (string)($g['who'] ?? ''),
                'target' => (string)($g['target'] ?? ''),
                'expires' => date('Y-m-d H:i', $exp),
                'expires_ts' => $exp,
                'remaining' => (int)ceil(($exp - $now) / 60),
                'comment' => (string)($g['comment'] ?? ''),
                'created' => !empty($g['created']) ? date('Y-m-d H:i', (int)$g['created']) : '',
            ];
        }
        usort($rows, function ($a, $b) {
            return $a['expires_ts'] <=> $b['expires_ts'];
        });
        return ['rows' => $rows];
    }

    /**
     * POST temp/add: who, target, minutes (5-10080, default = Settings), comment.
     */
    public function addAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => L10n::t('Use POST.')];
        }
        $who = self::normaliseWho($this->request->getPost('who'));
        if ($who === null) {
            return ['status' => 'failed', 'message' => L10n::t('Who: enter the IPv4 address of a client or an Active Directory user name.')];
        }
        $target = self::normaliseTarget($this->request->getPost('target'));
        if ($target === null) {
            return ['status' => 'failed', 'message' => L10n::t('Destination: enter * (any destination), a host name (www.example.com) or a domain with a leading dot (.example.com = the domain and all its subdomains).')];
        }
        $minutes = trim((string)$this->request->getPost('minutes'));
        if ($minutes === '') {
            $minutes = (string)(new ProxyPolicies())->general->temp_minutes;
        }
        if (!ctype_digit($minutes) || (int)$minutes < 5 || (int)$minutes > 10080) {
            return ['status' => 'failed', 'message' => L10n::t('Duration: 5 to 10080 minutes (7 days).')];
        }
        // free text shown in the GUI: one line of printable characters, the GUI escapes it
        $comment = (string)$this->request->getPost('comment');
        $comment = mb_check_encoding($comment, 'UTF-8') ? $comment : '';
        $comment = mb_substr(trim(preg_replace('/[\x00-\x1f\x7f]+/', ' ', $comment)), 0, 200, 'UTF-8');
        $now = time();
        $grant = [
            'id' => bin2hex(random_bytes(8)), 'who' => $who, 'target' => $target,
            'expires' => $now + (int)$minutes * 60, 'comment' => $comment, 'created' => $now,
        ];
        $full = false;
        $ok = self::update(function ($grants) use ($grant, &$full) {
            if (count($grants) >= self::MAX_GRANTS) {
                $full = true;
                return null;
            }
            $grants[] = $grant;
            return $grants;
        });
        if ($full) {
            return ['status' => 'failed', 'message' => L10n::t('Too many temporary accesses: delete some first.')];
        }
        if (!$ok) {
            return ['status' => 'failed', 'message' => L10n::t('Could not write the temporary access file.')];
        }
        return ['status' => 'ok', 'id' => $grant['id'], 'message' => sprintf(
            L10n::t('Temporary access granted until %s (active within 10 seconds, no Apply needed).'),
            date('Y-m-d H:i', $grant['expires'])
        )];
    }

    /**
     * POST temp/del/{id}
     */
    public function delAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => L10n::t('Use POST.')];
        }
        $id = (string)$id;
        if (!preg_match('/^[a-f0-9]{1,32}$/', $id)) {
            return ['status' => 'failed', 'message' => L10n::t('Temporary access not found.')];
        }
        $found = false;
        $ok = self::update(function ($grants) use ($id, &$found) {
            $keep = array_values(array_filter($grants, function ($g) use ($id) {
                return (string)($g['id'] ?? '') !== $id;
            }));
            $found = count($keep) != count($grants);
            return $keep;
        });
        if (!$found) {
            return ['status' => 'failed', 'message' => L10n::t('Temporary access not found.')];
        }
        return $ok ? ['status' => 'ok'] : ['status' => 'failed', 'message' => L10n::t('Could not write the temporary access file.')];
    }
}
