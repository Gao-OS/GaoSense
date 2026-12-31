#!/bin/sh
# Disposable guest only. Require a clean slate and generate synthetic data
# from scratch. Do not change the permissions of any existing service files.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "${1:-}" = --ephemeral-ci ] &&
  [ "$(sysctl -n kern.vm_guest)" != none ] && [ "$(id -u)" = 0 ] || exit 64

umask 022
for path in /var/netflow /var/captiveportal /usr/local/etc/suricata /var/log/filter \
    /tmp/ping /tmp/captures /tmp/rules_internal.json /var/db/kea /var/db/dnsmasq.leases \
    /var/log/suricata/eve.json /usr/local/opnsense/scripts/captiveportal; do
  [ ! -e "$path" ] && [ ! -L "$path" ] || exit 1
done
mkdir -p /var/netflow /var/captiveportal /usr/local/etc/suricata/rules /var/log/filter \
    /tmp/ping /tmp/captures /var/db/kea /usr/local/opnsense/scripts/captiveportal/htdocs_default

# Exercise the installed sqlite3 CLI in read-only mode through Configd.
sqlite=/usr/local/bin/sqlite3
"$sqlite" /var/netflow/interface_000300.sqlite <<'SQL'
CREATE TABLE timeserie(mtime TEXT, "if" TEXT, direction TEXT, octets INTEGER, packets INTEGER);
INSERT INTO timeserie VALUES(datetime('now'), 'igb0', 'in', 97, 2);
SQL
"$sqlite" /var/netflow/src_addr_000300.sqlite <<'SQL'
CREATE TABLE timeserie(mtime TEXT, "if" TEXT, direction TEXT, src_addr TEXT, octets INTEGER);
WITH RECURSIVE buckets(num) AS (VALUES(-1) UNION ALL SELECT num + 1 FROM buckets WHERE num < 3)
INSERT INTO timeserie
  SELECT datetime((CAST(strftime('%s','now') AS INTEGER)/300+num)*300,'unixepoch'),
         'mismatch0', 'in', '192.0.2.10', 1200 FROM buckets;
SQL
"$sqlite" /var/netflow/metadata.sqlite <<'SQL'
CREATE TABLE sync_timestamp(mtime INTEGER);
INSERT INTO sync_timestamp VALUES(1234);
SQL
"$sqlite" /var/captiveportal/captiveportal.sqlite <<'SQL'
CREATE TABLE cp_clients(zoneid INTEGER, ip_address TEXT, created INTEGER, deleted INTEGER, username TEXT);
INSERT INTO cp_clients VALUES(2, '192.0.2.7', 42, 0, 'private');
SQL
"$sqlite" /usr/local/etc/suricata/rules/rules.sqlite <<'SQL'
CREATE TABLE rules(sid INTEGER, rev INTEGER, source TEXT, enabled INTEGER, action TEXT);
CREATE TABLE local_rule_changes(sid INTEGER, enabled INTEGER, action TEXT);
CREATE TABLE metadata_histogram(property TEXT, value TEXT, number_of_rules INTEGER);
INSERT INTO rules VALUES(15,1,'lab',1,'alert');
INSERT INTO local_rule_changes VALUES(15,0,'drop');
INSERT INTO metadata_histogram VALUES('severity','high',2);
SQL
echo 'hello' > /usr/local/opnsense/scripts/captiveportal/htdocs_default/index.html
id=22bdc2c9-195b-460a-8213-bee40b418802
# One synthetic classic pcap record, seven saved bytes of twelve on the wire.
{
  printf '\241\262\303\324\000\002\000\004'
  dd if=/dev/zero bs=1 count=8 2>/dev/null
  printf '\000\000\377\377\000\000\000\001'
  dd if=/dev/zero bs=1 count=8 2>/dev/null
  printf '\000\000\000\007\000\000\000\014private'
} > "/tmp/captures/${id}_em0.pcap"
chmod 0600 "/tmp/captures/${id}_em0.pcap"
for job in ping captures; do
  echo '{"settings":"private"}' > "/tmp/$job/$id.json"
done
echo '4 packets transmitted, 3 packets received, 25% packet loss' > "/tmp/ping/$id.log"
echo '<134>1 2026-12-18T13:33:06.315+00:00 router filterlog 126 - - 58,,,private,igb0,match,pass,out,4,0x0,private' > /var/log/filter/filter_20261218.log
echo '{"timestamp":"2026-12-18T13:33:06Z","alert":{"signature_id":73,"severity":1,"action":"allowed","signature":"private"}}' > /var/log/suricata/eve.json
echo '{"source_nat":[{"interface":"lan","extra":"private"}],"destination_nat":[{"to_port":"443"}]}' > /tmp/rules_internal.json
echo '1700000000 00:11:22:33:44:55 192.0.2.6 private private' > /var/db/dnsmasq.leases
cat >/var/db/kea/kea-leases4.csv <<'CSV'
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,state
192.0.2.1,private,private,3600,1700000000,1,0
CSV
cat >/var/db/kea/kea-leases6.csv <<'CSV'
address,duid,valid_lifetime,expire,subnet_id,lease_type,prefix_len,state
2001:db8::,private,7200,1700000000,2,2,56,0
CSV
[ ! -e /tmp/pkg_upgrade.json ] && [ ! -L /tmp/pkg_upgrade.json ] || exit 1
cat >/tmp/pkg_upgrade.json <<'PLAN'
{"api_version":"2","connection":"ok","repository":"ok","last_check":"fixture","needs_reboot":"0","new_packages":[],"upgrade_packages":[],"downgrade_packages":[],"remove_packages":[],"reinstall_packages":[],"mirror":"private"}
PLAN
