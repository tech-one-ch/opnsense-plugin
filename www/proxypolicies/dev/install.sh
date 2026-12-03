#!/bin/sh
# Install (or update) the Proxy Policies (proxypolicies) plugin on an OPNsense box over SSH.
# Usage: SSH_CMD="ssh root@firewall" ./install.sh
#        (development only: the package is the normal way, see ../README.md)
# 1. backs up config.xml to /conf/backup/manual/config-before-proxypolicies-install-<date>.xml
# 2. copies src/opnsense/* to /usr/local/opnsense/ and src/etc/* to /usr/local/etc/
# 3. clears the GUI caches, restarts configd (new actions), runs the model migrations
# The Squid files are only rewritten on Apply (GUI or POST /api/proxypolicies/service/reconfigure).
set -eu
SSH_CMD="${SSH_CMD:?set SSH_CMD to the ssh command of the firewall, e.g. SSH_CMD=\"ssh root@firewall\"}"
HERE="$(cd "$(dirname "$0")" && pwd)"

$SSH_CMD 'mkdir -p /conf/backup/manual && cp /conf/config.xml /conf/backup/manual/config-before-proxypolicies-install-$(date +%Y%m%d%H%M%S).xml'
tar -C "$HERE/../src" -cf - opnsense etc | $SSH_CMD 'tar -C /usr/local -xf - && \
  find /usr/local/opnsense/mvc/app/controllers/OPNsense/ProxyPolicies /usr/local/opnsense/mvc/app/models/OPNsense/ProxyPolicies \
       /usr/local/opnsense/mvc/app/views/OPNsense/ProxyPolicies /usr/local/opnsense/scripts/proxypolicies \
       /usr/local/opnsense/www/js/proxypolicies \
       /usr/local/opnsense/service/conf/actions.d/actions_proxypolicies.conf \
       /usr/local/opnsense/service/conf/actions.d/actions_proxypolicieswpad.conf \
       /usr/local/etc/inc/plugins.inc.d/proxypolicies.inc /usr/local/etc/newsyslog.conf.d/proxypolicies -exec chown root:wheel {} + && \
  chmod 755 /usr/local/opnsense/scripts/proxypolicies/*.php /usr/local/opnsense/scripts/proxypolicies/*.sh /usr/local/opnsense/scripts/proxypolicies/*.py && \
  rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
        /var/lib/php/tmp/mdl_cache_OPNsense_ProxyPolicies_ProxyPolicies.json && \
  service configd restart >/dev/null && \
  /usr/local/opnsense/mvc/script/run_migrations.php OPNsense/ProxyPolicies && \
  /usr/local/opnsense/scripts/proxypolicies/menu.php >/dev/null && \
  (nohup /usr/local/sbin/configctl cron restart >/dev/null 2>&1 &) && \
  ([ -f /usr/local/etc/squid/proxypolicies/wpad-lighttpd.conf ] && /usr/local/opnsense/scripts/proxypolicies/wpad.sh start >/dev/null 2>&1 || true) && \
  echo "proxypolicies installed: press Apply"'
