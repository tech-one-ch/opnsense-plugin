<?php

/*
 * Proxy Policies: catalog of public domain lists (categories) that fetch.php can read (one name per line, hosts file,
 * AdBlock "||name^"). Adding a category creates a domain list with its URL (downloaded every 24 h, each name covers its
 * subdomains). Sources (checked 2026-11-26, sizes = entries at that date):
 *  - UT1 (Universite Toulouse Capitole) blacklists, GitHub mirror olbat/ut1-blacklists, file blacklists/<cat>/domains
 *    (the "adult" category is split in several files there: not offered, use the StevenBlack / HaGeZi lists);
 *  - StevenBlack/hosts (hosts format) and its "-only" alternates;
 *  - HaGeZi dns-blocklists, "wildcard/<name>-onlydomains.txt" (one domain per line, subdomains included).
 * Built-in lists (no download, names written in the list, checked on Windows 11 2026-11-27): services Windows needs.
 * "Windows essentials" is added as an exception "via the proxy" for every network (Windows fetches these names as the
 * computer, without the user's Active Directory sign-in, so a rule after the sign-in would not see them).
 */

namespace OPNsense\ProxyPolicies;

class Categories
{
    const UT1 = 'https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/';
    const HAGEZI = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/';
    const STEVENBLACK = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/';

    /**
     * id => [English name, English description, url, approximate number of entries]
     */
    private static function raw()
    {
        return [
            // advertising, tracking, malware (whole-network protection)
            'ads_malware' => ['Ads and malware (StevenBlack)', 'Advertising, tracking and malware hosts, unified list of StevenBlack/hosts.', self::STEVENBLACK . 'hosts', 82000],
            'hagezi_light' => ['Ads, tracking, malware: light (HaGeZi)', 'HaGeZi "Light": ads, tracking, metrics, phishing and malware, very few false positives.', self::HAGEZI . 'light-onlydomains.txt', 86000],
            'hagezi_multi' => ['Ads, tracking, malware: normal (HaGeZi)', 'HaGeZi "Multi Normal": all-round protection against ads, tracking, malware, scam and phishing.', self::HAGEZI . 'multi-onlydomains.txt', 190000],
            'hagezi_pro' => ['Ads, tracking, malware: pro (HaGeZi)', 'HaGeZi "Pro": extended protection, recommended by its author, some false positives possible.', self::HAGEZI . 'pro-onlydomains.txt', 246000],
            'hagezi_ultimate' => ['Ads, tracking, malware: ultimate (HaGeZi)', 'HaGeZi "Ultimate": aggressive protection, more false positives (for experienced users).', self::HAGEZI . 'ultimate-onlydomains.txt', 289000],
            'hagezi_popupads' => ['Pop-up ads (HaGeZi)', 'Pop-up, pop-under and other annoying advertising.', self::HAGEZI . 'popupads-onlydomains.txt', 70000],
            'ut1_publicite' => ['Advertising (UT1)', 'Advertising servers (UT1 category "publicite").', self::UT1 . 'publicite/domains', 4300],
            // threats
            'hagezi_tif_mini' => ['Threat intelligence: mini (HaGeZi)', 'Malware, phishing, scam, cryptojacking and command and control servers, recent entries only.', self::HAGEZI . 'tif.mini-onlydomains.txt', 132000],
            'hagezi_tif_medium' => ['Threat intelligence: medium (HaGeZi)', 'Malware, phishing, scam, cryptojacking and command and control servers.', self::HAGEZI . 'tif.medium-onlydomains.txt', 231000],
            'hagezi_tif' => ['Threat intelligence: full (HaGeZi)', 'Malware, phishing, scam, cryptojacking and command and control servers, full list. Very large (about 880,000 names): slower Squid reloads and more memory, prefer the medium list on small firewalls.', self::HAGEZI . 'tif-onlydomains.txt', 882000],
            'ut1_malware' => ['Malware (UT1)', 'Sites distributing malware (UT1 category "malware").', self::UT1 . 'malware/domains', 244000],
            'ut1_phishing' => ['Phishing (UT1)', 'Phishing and fraud sites (UT1 category "phishing").', self::UT1 . 'phishing/domains', 245000],
            'ut1_cryptojacking' => ['Cryptojacking (UT1)', 'In-browser cryptocurrency mining (UT1 category "cryptojacking").', self::UT1 . 'cryptojacking/domains', 11500],
            'ut1_stalkerware' => ['Stalkerware (UT1)', 'Spying applications and their servers (UT1 category "stalkerware").', self::UT1 . 'stalkerware/domains', 500],
            'ut1_ddos' => ['DDoS services (UT1)', 'Booter / stresser services (UT1 category "ddos").', self::UT1 . 'ddos/domains', 400],
            'hagezi_fake' => ['Fake shops and scams (HaGeZi)', 'Fake shops, fake streaming, rip-off and cost traps.', self::HAGEZI . 'fake-onlydomains.txt', 10300],
            'stevenblack_fakenews' => ['Fake news (StevenBlack)', 'Fake news sites (StevenBlack "fakenews-only").', self::STEVENBLACK . 'alternates/fakenews-only/hosts', 2200],
            // bypass of the filtering
            'hagezi_bypass' => ['DoH, VPN, proxies, Tor (HaGeZi)', 'Encrypted DNS (DoH), VPN, proxy and Tor services used to bypass the filtering.', self::HAGEZI . 'doh-vpn-proxy-bypass-onlydomains.txt', 16500],
            'ut1_vpn' => ['VPN (UT1)', 'VPN services (UT1 category "vpn").', self::UT1 . 'vpn/domains', 6000],
            'ut1_redirector' => ['Anonymous proxies and redirectors (UT1)', 'Web proxies and translation or redirection sites used to bypass the filtering (UT1 category "redirector").', self::UT1 . 'redirector/domains', 132000],
            'ut1_remote_control' => ['Remote control (UT1)', 'Remote desktop services such as TeamViewer (UT1 category "remote-control").', self::UT1 . 'remote-control/domains', 170],
            'hagezi_urlshortener' => ['URL shorteners (HaGeZi)', 'Link shorteners, often used to hide the real destination.', self::HAGEZI . 'urlshortener-onlydomains.txt', 9600],
            'hagezi_dyndns' => ['Dynamic DNS (HaGeZi)', 'Dynamic DNS services, often abused by malware.', self::HAGEZI . 'dyndns-onlydomains.txt', 1900],
            // content
            'stevenblack_porn' => ['Adult content (StevenBlack)', 'Pornography (StevenBlack "porn-only").', self::STEVENBLACK . 'alternates/porn-only/hosts', 77000],
            'hagezi_nsfw' => ['Adult content (HaGeZi)', 'Adult content, NSFW (HaGeZi "nsfw").', self::HAGEZI . 'nsfw-onlydomains.txt', 81000],
            'ut1_mixed_adult' => ['Mixed adult content (UT1)', 'Sites with some adult content (UT1 category "mixed_adult").', self::UT1 . 'mixed_adult/domains', 150],
            'ut1_lingerie' => ['Lingerie (UT1)', 'Lingerie and swimwear (UT1 category "lingerie").', self::UT1 . 'lingerie/domains', 190],
            'ut1_dating' => ['Dating (UT1)', 'Dating sites (UT1 category "dating").', self::UT1 . 'dating/domains', 10500],
            'ut1_gambling' => ['Gambling (UT1)', 'Online casinos, betting and lotteries (UT1 category "gambling").', self::UT1 . 'gambling/domains', 48000],
            'stevenblack_gambling' => ['Gambling (StevenBlack)', 'Online casinos and betting (StevenBlack "gambling-only").', self::STEVENBLACK . 'alternates/gambling-only/hosts', 6700],
            'hagezi_gambling_mini' => ['Gambling: mini (HaGeZi)', 'Online casinos and betting, most used sites (HaGeZi "gambling mini").', self::HAGEZI . 'gambling.mini-onlydomains.txt', 55000],
            'hagezi_gambling' => ['Gambling: full (HaGeZi)', 'Online casinos and betting, full list. Very large (about 700,000 names): slower Squid reloads and more memory, prefer the UT1 or mini list.', self::HAGEZI . 'gambling-onlydomains.txt', 698000],
            'ut1_drogue' => ['Drugs (UT1)', 'Drug sites (UT1 category "drogue").', self::UT1 . 'drogue/domains', 600],
            'ut1_agressif' => ['Violence and hate (UT1)', 'Aggressive, racist or hateful content (UT1 category "agressif").', self::UT1 . 'agressif/domains', 360],
            'ut1_dangerous_material' => ['Dangerous material (UT1)', 'Weapons, explosives and other dangerous material (UT1 category "dangerous_material").', self::UT1 . 'dangerous_material/domains', 35],
            'ut1_sect' => ['Sects (UT1)', 'Sects and cults (UT1 category "sect").', self::UT1 . 'sect/domains', 140],
            'ut1_hacking' => ['Hacking (UT1)', 'Hacking and cracking sites (UT1 category "hacking").', self::UT1 . 'hacking/domains', 270],
            'ut1_warez' => ['Warez and piracy (UT1)', 'Pirated software and media (UT1 category "warez").', self::UT1 . 'warez/domains', 1500],
            'hagezi_anti_piracy' => ['Piracy (HaGeZi)', 'Illegal streaming, torrent and download sites (HaGeZi "anti piracy").', self::HAGEZI . 'anti.piracy-onlydomains.txt', 64000],
            // leisure and productivity
            'ut1_social_networks' => ['Social networks (UT1)', 'Facebook, Instagram, TikTok, X and other social networks (UT1 category "social_networks").', self::UT1 . 'social_networks/domains', 700],
            'hagezi_social' => ['Social networks (HaGeZi)', 'Social networks and their content servers (HaGeZi "social").', self::HAGEZI . 'social-onlydomains.txt', 8300],
            'stevenblack_social' => ['Social networks (StevenBlack)', 'Social networks (StevenBlack "social-only").', self::STEVENBLACK . 'alternates/social-only/hosts', 3800],
            'ut1_chat' => ['Chat (UT1)', 'Chat and instant messaging sites (UT1 category "chat").', self::UT1 . 'chat/domains', 270],
            'ut1_webmail' => ['Webmail (UT1)', 'Web mail services (UT1 category "webmail").', self::UT1 . 'webmail/domains', 400],
            'ut1_games' => ['Online games (UT1)', 'Online games and gaming sites (UT1 category "games").', self::UT1 . 'games/domains', 34000],
            'ut1_audio_video' => ['Audio and video streaming (UT1)', 'Audio and video streaming sites (UT1 category "audio-video").', self::UT1 . 'audio-video/domains', 3700],
            'ut1_radio' => ['Web radio (UT1)', 'Web radio stations (UT1 category "radio").', self::UT1 . 'radio/domains', 570],
            'ut1_download' => ['Downloads (UT1)', 'Software and file download sites (UT1 category "download").', self::UT1 . 'download/domains', 4000],
            'ut1_filehosting' => ['File hosting (UT1)', 'File sharing and cloud storage sites (UT1 category "filehosting").', self::UT1 . 'filehosting/domains', 940],
            'ut1_shopping' => ['Shopping (UT1)', 'Online shops (UT1 category "shopping").', self::UT1 . 'shopping/domains', 37000],
            'ut1_sports' => ['Sports (UT1)', 'Sports sites (UT1 category "sports").', self::UT1 . 'sports/domains', 2400],
            'ut1_press' => ['News (UT1)', 'News and press sites (UT1 category "press").', self::UT1 . 'press/domains', 4600],
            'ut1_jobsearch' => ['Job search (UT1)', 'Job search sites (UT1 category "jobsearch").', self::UT1 . 'jobsearch/domains', 61000],
            'ut1_financial' => ['Finance (UT1)', 'Banks and financial information (UT1 category "financial").', self::UT1 . 'financial/domains', 470],
            'ut1_bitcoin' => ['Cryptocurrencies (UT1)', 'Cryptocurrency exchanges and sites (UT1 category "bitcoin").', self::UT1 . 'bitcoin/domains', 1400],
            'ut1_celebrity' => ['Celebrities (UT1)', 'Celebrity and people news (UT1 category "celebrity").', self::UT1 . 'celebrity/domains', 640],
            'ut1_manga' => ['Manga (UT1)', 'Manga and comics sites (UT1 category "manga").', self::UT1 . 'manga/domains', 650],
            'hagezi_tiktok' => ['TikTok tracking (HaGeZi)', 'Tracking of TikTok (the app itself keeps working).', self::HAGEZI . 'native.tiktok-onlydomains.txt', 550],
            'hagezi_winoffice' => ['Windows and Office telemetry (HaGeZi)', 'Telemetry of Windows and Office (updates keep working).', self::HAGEZI . 'native.winoffice-onlydomains.txt', 400],
        ];
    }

    /**
     * Built-in allow lists: id => [English name, English description, names (leading dot = subdomains too), exception]
     */
    private static function builtin()
    {
        return [
            'windows_essentials' => ['Windows essentials', 'Internet connectivity test (no more "No Internet access"), certificate revocation and root certificate updates, SmartScreen. Added as an exception for every network: always allowed, before the Active Directory sign-in.', [
                // network connectivity status indicator (NCSI)
                'www.msftconnecttest.com', 'ipv6.msftconnecttest.com', 'www.msftncsi.com', 'ipv6.msftncsi.com',
                // certificate revocation (CRL / OCSP) and intermediate certificates of the common public CAs
                '.lencr.org', 'ocsp.digicert.com', 'crl3.digicert.com', 'crl4.digicert.com', 'cacerts.digicert.com',
                'ocsp.sectigo.com', 'crl.sectigo.com', 'crt.sectigo.com', 'ocsp.usertrust.com', 'crl.usertrust.com',
                'ocsp.comodoca.com', 'crl.comodoca.com', 'ocsp.globalsign.com', 'crl.globalsign.com', 'secure.globalsign.com',
                '.pki.goog', 'ocsp.entrust.net', 'crl.entrust.net', 'aia.entrust.net', 'ocsp.godaddy.com', 'crl.godaddy.com',
                'certificates.godaddy.com', '.amazontrust.com', 'ocsp.quovadisglobal.com', 'crl.quovadisglobal.com',
                'crl.microsoft.com', 'oneocsp.microsoft.com', 'ocsp.msocsp.com', 'ctldl.windowsupdate.com',
                // Microsoft Defender SmartScreen
                '.smartscreen.microsoft.com', '.smartscreen-prod.microsoft.com',
            ], true],
            'windows_update' => ['Windows Update and Microsoft Edge', 'Windows Update, Delivery Optimization, Microsoft Store downloads and Microsoft Edge updates. Use it in an allow rule.', [
                '.windowsupdate.com', '.update.microsoft.com', '.windowsupdate.microsoft.com', '.delivery.mp.microsoft.com',
                '.dsp.mp.microsoft.com', 'download.microsoft.com', 'go.microsoft.com', 'edge.microsoft.com',
                'msedge.api.cdp.microsoft.com', 'config.edge.skype.com', '.msedge.net',
            ], false],
            'microsoft_signin' => ['Microsoft 365 sign-in', 'Microsoft and Entra ID (Azure AD) sign-in pages: Microsoft 365, Teams, OneDrive accounts. The services themselves need their own lists. Use it in an allow rule.', [
                '.login.microsoftonline.com', 'login.microsoft.com', 'login.live.com', 'account.live.com',
                '.msauth.net', '.msftauth.net', '.msauthimages.net', '.msftauthimages.net',
                'enterpriseregistration.windows.net', 'autologon.microsoftazuread-sso.com',
            ], false],
        ];
    }

    /**
     * The catalog, translated: id => [id, name, description, url, size, kind (block|allow)]
     */
    public static function catalog()
    {
        $out = [];
        foreach (self::builtin() as $id => list($name, $descr, $names)) {
            $out[$id] = ['id' => $id, 'name' => L10n::t($name), 'description' => L10n::t($descr), 'url' => '',
                'size' => count($names), 'kind' => 'allow'];
        }
        foreach (self::raw() as $id => list($name, $descr, $url, $size)) {
            $out[$id] = ['id' => $id, 'name' => L10n::t($name), 'description' => L10n::t($descr), 'url' => $url, 'size' => $size,
                'kind' => 'block'];
        }
        return $out;
    }

    /**
     * Uuid of the domain list of a catalog entry when it is already installed, or null (downloaded list: same URL;
     * built-in list: a list without URL named after the entry, with the entry's name as description, so that a list
     * of the user with the same name is not mistaken for it).
     */
    public static function installed(ProxyPolicies $mdl, array $cat)
    {
        if ($cat['url'] !== '') {
            return self::installedList($mdl, $cat['url']);
        }
        $descr = self::builtin()[$cat['id']][0] ?? null;
        foreach ($mdl->domainlists->domainlist->iterateItems() as $uuid => $dl) {
            if (preg_match('/^' . preg_quote($cat['id'], '/') . '(_[0-9]+)?$/i', (string)$dl->name)
                && trim((string)$dl->url) === '' && (string)$dl->description === $descr) {
                return $uuid;
            }
        }
        return null;
    }

    /**
     * Domain list name for a category: the id, sanitised to the model mask, made unique in the model.
     */
    public static function listName(ProxyPolicies $mdl, $id)
    {
        $base = substr(preg_replace('/[^a-zA-Z0-9_\-]/', '_', (string)$id), 0, 60);
        $base = $base !== '' ? $base : 'category';
        $used = [];
        foreach ($mdl->domainlists->domainlist->iterateItems() as $dl) {
            $used[strtolower((string)$dl->name)] = true;
        }
        $name = $base;
        for ($i = 2; isset($used[strtolower($name)]); $i++) {
            $name = substr($base, 0, 60) . '_' . $i;
        }
        return $name;
    }

    /**
     * Uuid of the domain list that already downloads this URL, or null.
     */
    public static function installedList(ProxyPolicies $mdl, $url)
    {
        foreach ($mdl->domainlists->domainlist->iterateItems() as $uuid => $dl) {
            if (trim((string)$dl->url) === $url) {
                return $uuid;
            }
        }
        return null;
    }

    /**
     * Add the domain list of a category to the model (not validated, not saved: the caller does both).
     * @return array [uuid|null, error message|null, true when the list already existed]
     */
    public static function addList(ProxyPolicies $mdl, $id)
    {
        $cat = self::catalog()[(string)$id] ?? null;
        if ($cat === null) {
            return [null, L10n::t('Unknown category.'), false];
        }
        $existing = self::installed($mdl, $cat);
        if ($existing !== null) {
            return [$existing, null, true];
        }
        $builtin = self::builtin()[$cat['id']] ?? null;
        if ($builtin !== null) {
            $node = $mdl->domainlists->domainlist->add();
            $node->enabled = '1';
            $node->name = self::listName($mdl, $cat['id']);
            $node->url = '';
            $node->wildcard = '0';
            $node->domains = implode("\n", $builtin[2]);
            $node->description = substr($builtin[0], 0, 255);
            $uuid = $node->getAttribute('uuid');
            if ($builtin[3]) {
                // exception "via the proxy", every network (no network selected)
                $bp = $mdl->bypasses->bypass->add();
                $bp->enabled = '1';
                $bp->method = 'proxy';
                $bp->destination = '';
                $bp->domainlists = $uuid;
                $bp->networks = '';
                $bp->description = substr($builtin[0], 0, 255);
            }
            return [$uuid, null, false];
        }
        $node = $mdl->domainlists->domainlist->add();
        $node->enabled = '1';
        $node->name = self::listName($mdl, $cat['id']);
        $node->url = $cat['url'];
        $node->refresh = '24';
        $node->wildcard = '1';
        $node->domains = '';
        // description: a single line of plain text (DescriptionField)
        $node->description = substr(preg_replace('/[^\x20-\x7e]/', '', self::raw()[$cat['id']][0]), 0, 255);
        return [$node->getAttribute('uuid'), null, false];
    }

    /**
     * Validation messages of the whole model as one text, or '' when valid.
     */
    public static function validationErrors(ProxyPolicies $mdl)
    {
        ProxyPolicies::resetRelationCache();
        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            $errors[] = $msg->getField() . ': ' . L10n::t($msg->getMessage());
        }
        return implode("\n", array_unique($errors));
    }
}
