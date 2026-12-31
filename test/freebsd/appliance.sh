#!/bin/sh
# Only run in a disposable, stock FreeBSD CI guest. Never run on a firewall.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "${1:-}" = --ephemeral-ci ] &&
  [ "$(sysctl -n kern.vm_guest)" != none ] && [ "$(id -u)" = 0 ] &&
  [ ! -e /conf ] && [ ! -L /conf ] &&
  [ ! -e /usr/local/opnsense ] && [ ! -e /usr/local/etc/gaosense.password ] &&
  [ ! -e /usr/local/libexec/gaosense ] && [ ! -e /usr/local/libexec/gaosense-configd ] &&
  [ ! -e /etc/rc.conf.d/gaosense ] && [ ! -e /var/db/gaosense-configd ] &&
  [ ! -e /usr/local/sbin/gaosense-pf ] && [ ! -e /var/db/gaosense-pf ] &&
  [ ! -e /usr/local/sbin/gaosense-filter ] && [ ! -e /usr/local/sbin/gaosense-gateway ] &&
  [ ! -e /usr/local/etc/rc.d/gaosense_gateway ] && [ ! -e /var/run/gaosense-gateway ] &&
  [ ! -e /var/db/gaosense-templates ] && [ ! -e /usr/local/sbin/gaosense-template ] && \
  [ ! -e /var/db/gaosense-candidates ] && [ ! -e /usr/local/sbin/gaosense-config ] &&
  [ ! -e /usr/local/sbin/gaosense-service ] && [ ! -e /usr/local/sbin/gaosense-import ] && [ ! -e /var/run/gaosense-configd ] || exit 64

export LANG=C.UTF-8 LC_ALL=C.UTF-8 MIX_ENV=prod
export HEX_CACERTS_PATH=/usr/local/share/certs/ca-root-nss.crt
export ASSUME_ALWAYS_YES=yes
root=$(pwd)
plugin="$root/plugin-builder/sysutils/gaosense"
release="$root/console/_build/prod/rel/gao_sense_web"
daemon_release="$root/configd/_build/prod/rel/gao_sense_configd"
test -f "$plugin/Makefile"
test ! -e "$root/configd/_build"
test ! -e "$root/console/_build"
freebsd-version -ku
pkg install -y erlang elixir ca_root_nss curl sqlite3
elixir --version
mix local.hex --force
mix local.rebar --force
(
  cd console
  mix deps.get --only prod --check-locked
  mix compile --warnings-as-errors
  mix release
)
(
  cd configd
  MIX_ENV="test" mix test --warnings-as-errors
  mix compile --warnings-as-errors
  mix release
)
(
  cd "$plugin"
  make check
  make GAOSENSE_RELEASE="$release" GAOSENSE_CONFIGD_RELEASE="$daemon_release" package
)
pf_mode=${2:-}
set -- "$plugin"/work/pkg/os-gaosense-*.pkg
test "$#" -eq 1
test -s "$1"
pkg info -l -F "$1" > /tmp/gaosense-files
grep '/libexec/gaosense/erts-.*bin/beam.smp' /tmp/gaosense-files
grep '/libexec/gaosense-configd/erts-.*bin/beam.smp' /tmp/gaosense-files
grep '/etc/rc.d/gaosense$' /tmp/gaosense-files
grep '/etc/rc.d/gaosense_configd$' /tmp/gaosense-files
grep '/sbin/gaosense-import$' /tmp/gaosense-files
grep '/sbin/gaosense-service$' /tmp/gaosense-files
grep '/sbin/gaosense-config$' /tmp/gaosense-files
grep '/sbin/gaosense-template$' /tmp/gaosense-files
grep '/sbin/gaosense-filter$' /tmp/gaosense-files
grep '/sbin/gaosense-pf$' /tmp/gaosense-files
grep '/sbin/gaosense-gateway$' /tmp/gaosense-files
grep '/etc/rc.d/gaosense_gateway$' /tmp/gaosense-files
grep '/etc/rc.d/gaosense_kea$' /tmp/gaosense-files
grep '/etc/rc.d/gaosense_kea6$' /tmp/gaosense-files
grep '/etc/rc.d/gaosense_radvd$' /tmp/gaosense-files
grep '/libexec/gaosense-ipv6$' /tmp/gaosense-files
grep '/libexec/gaosense-unbound$' /tmp/gaosense-files
grep '/gaosense-configd/lib/xmerl-.*ebin/xmerl_sax_parser.beam$' /tmp/gaosense-files
grep '/licenses/duskmoon_icons/LICENSE$' /tmp/gaosense-files
grep '/licenses/Apache-2.0.txt$' /tmp/gaosense-files
if grep -E '(/releases/COOKIE|/gaosense.password|/\.env)$' /tmp/gaosense-files; then exit 1; fi

# Test the direct FreeBSD process adapter before enabling stricter visibility.
mkdir -p /usr/local/opnsense/version
echo '{"product_id":"opnsense","product_name":"OPNsense","product_version":"26.7.1_2"}' > /usr/local/opnsense/version/core
(
  cd console
  GAOSENSE_DEMO=1 mix run --no-start --no-compile -e '
    {:ok, snapshot} = GaoSense.Local.snapshot()
    true = Enum.any?(snapshot.interfaces, &(&1.name == "lo0"))
    IO.inspect(snapshot.visibility, label: "Process visibility")
    if System.cmd("/sbin/sysctl", ["-n", "security.bsd.see_other_uids", "security.bsd.see_other_gids"]) == {"1\n1\n", 0} do
      :full = snapshot.visibility
    end
  '
)

# There must be no reliance on the build VM's global Mix or Erlang installation.
pkg delete -y elixir erlang
# sh caches the earlier mix lookup. Verify absence from a fresh shell.
if /bin/sh -c 'command -v erl || command -v mix'; then exit 1; fi
test ! -x /usr/local/bin/erl
test ! -x /usr/local/bin/mix
pkg add "$1"
for runtime in /usr/local/libexec/gaosense /usr/local/libexec/gaosense-configd; do
  for binary in "$runtime"/erts-*/bin/beam.smp "$runtime"/lib/crypto-*/priv/lib/crypto.so; do
    ldd "$binary" > /tmp/gs-libraries
    cat /tmp/gs-libraries
    if grep -q 'not found' /tmp/gs-libraries; then exit 1; fi
  done
done
sysctl security.bsd.see_other_uids=0 security.bsd.see_other_gids=0
rc=/usr/local/etc/rc.d/gaosense
cfg_rc=/usr/local/etc/rc.d/gaosense_configd
secret=/usr/local/etc/gaosense.password
socket=/var/run/gaosense-configd/control.sock
state=/var/db/gaosense-configd
web_uid=$(id -u _gaosense)
cfg_uid=$(id -u _gsconfigd)
gid=$(id -g _gaosense)
test "$web_uid" -gt 0 && test "$cfg_uid" -gt 0 || exit 1
test "$web_uid" != "$cfg_uid"
test "$(id -g _gsconfigd)" = "$gid"
test -x "$rc"
test -x "$cfg_rc"
if "$cfg_rc" enabled || "$cfg_rc" onestatus; then exit 1; fi
test -x /usr/local/libexec/gaosense-ipv6
for ip6_rc in /usr/local/etc/rc.d/gaosense_kea6 /usr/local/etc/rc.d/gaosense_radvd; do
    test -x "$ip6_rc"
    if "$ip6_rc" enabled || "$ip6_rc" onestatus || "$ip6_rc" onestart; then exit 1; fi
done
test ! -f "$secret"
if "$rc" onestatus || "$rc" onestart; then exit 1; fi
trap 'tail -n 45 /var/log/messages || true' EXIT
umask 077

# Execute fixed CI expressions in a separate, non-distributed client VM.
# Use the installed release after removal of the system Erlang toolchain.
configd_eval() (
  cd /
  # Expand the expression once, inside the unprivileged shell.
  # shellcheck disable=SC2016
  env -i PATH=/bin:/usr/bin:/sbin:/usr/sbin HOME=/nonexistent \
    ERL_FLAGS='+S 2:2 +fnu' RELEASE_DISTRIBUTION=none \
    RELEASE_COOKIE="$(openssl rand -hex 32)" GAOSENSE_TEST_EXPR="$2" \
    /bin/timeout -k 2 90 /usr/bin/su -m "$1" -c \
      'exec /usr/local/libexec/gaosense-configd/bin/gao_sense_configd eval "$GAOSENSE_TEST_EXPR"'
)

check_configd() {
  configd_eval _gaosense '
    true = Enum.any?(1..60, fn _ ->
      case GaoSense.Configd.Client.snapshot() do
        {:ok, %{version: "26.7.1_2", interfaces: rows}} ->
          Enum.any?(rows, &(&1.name == "lo0"))
        _ ->
          Process.sleep(250)
          false
      end
    end)
    {:error, :eacces} = File.read("/var/db/gaosense-configd/settings")
  '
  "$cfg_rc" onestatus
  test "$(ps -p "$(cat /var/run/gaosense-configd-child.pid)" -o uid= | tr -d ' ')" = "$cfg_uid"
  test -S "$socket"
  test "$(stat -f '%u:%g:%Lp' "${socket%/*}")" = "$cfg_uid:$gid:750"
  test "$(stat -f '%u:%g:%Lp' "$socket")" = "$cfg_uid:$gid:660"
  test "$(stat -f '%u:%g:%Lp' "$state")" = "$cfg_uid:$gid:700"
  test "$(stat -f '%u:%g:%Lp' "$state/settings")" = "$cfg_uid:$gid:600"
  test "$(stat -f '%u:%g:%Lp' /var/run/gaosense-configd-tmp)" = "$cfg_uid:$gid:700"
  echo "Configd snapshot, UID, socket and private state verified"
}

# The daemon starts independently without any operator password.
"$cfg_rc" onestart
check_configd
configd_eval nobody '
  path = "/var/run/gaosense-configd/control.sock"
  {:error, reason} = :gen_tcp.connect({:local, path}, 0, [:binary, active: false], 1000)
  true = reason in [:eacces, :eperm]
'
echo "Unrelated account could not open the control socket"
# Exercise the installed, privilege-dropping importer on unmodified
# upstream files. Both service UIDs must remain unable to open the XML.
fixture="$root/opnsense-fixtures/src"
confdir=/usr/local/opnsense/service/conf
importer=/usr/local/sbin/gaosense-import
snapshot="$state/compatibility.json"
install -d -o root -g wheel -m 0700 /conf
install -m 0640 "$fixture/etc/config.xml.sample" /conf/config.xml
install -d -m 0755 /usr/local/opnsense/service "$confdir" "$confdir/actions.d"
install -m 0644 "$fixture"/opnsense/service/conf/actions.d/actions_*.conf "$confdir/actions.d/"
test "$(find "$confdir/actions.d" -name 'actions_*.conf' | wc -l | tr -d ' ')" -eq 31
configd_eval _gsconfigd '
  {:error, :eacces} = File.read("/conf/config.xml")
  {:error, :not_imported} = GaoSense.Configd.Client.compatibility()
'
if "$importer" /tmp/untrusted; then exit 1; fi
"$importer"
if [ "$pf_mode" != --parallel-pf ]; then sh test/freebsd/pf_preview.sh --ephemeral-ci; fi
test "$(stat -f '%u:%g:%Lp' "$snapshot")" = "$cfg_uid:$gid:600"
cmp "$fixture/etc/config.xml.sample" /conf/config.xml
template=/usr/local/sbin/gaosense-template
test -x "$template"
sha=$("$template" preview | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
test "${#sha}" -eq 64
generation=$("$template" apply 0 "$sha" | sed -n 's/.*"active":"\([a-f0-9]*\)".*/\1/p')
test "${#generation}" -eq 64
bundle=/var/db/gaosense-templates/$generation
test "$(stat -f '%u:%Lp' "$bundle/dnsmasq")" = 0:600
grep -qx 'dnsmasq_skip="YES"' "$bundle/dnsmasq"
grep -qx 'hostwatch_enable="NO"' "$bundle/hostwatch"
grep -qx 'suricata_enable="NO"' "$bundle/suricata"
grep -qx 'netconf=no' "$bundle/keactrl.conf"
grep -qx 'listen on 127.0.0.1:2056' "$bundle/flowd.conf"
if "$template" apply 0 "$sha"; then exit 1; fi
"$template" restore 1 0 | grep -qF '"active":null'
"$template" history | grep -qF "$generation"
cmp "$fixture/etc/config.xml.sample" /conf/config.xml
echo "Verified atomic private EEx generation and restore"
candidate=/usr/local/sbin/gaosense-config
test -x "$candidate"
"$candidate" history
id=$("$candidate" stage 0 edge-1 example.org | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
test "${#id}" -eq 32
if "$candidate" export 1; then exit 1; fi
"$candidate" confirm "$id"
"$candidate" export 1
exported=/var/db/gaosense-candidates/candidate-1.xml
test "$(stat -f '%u:%Lp' "$exported")" = 0:600
sed 's|<hostname>OPNsense</hostname>|<hostname>edge-1</hostname>|;s|<domain>internal</domain>|<domain>example.org</domain>|' /conf/config.xml | cmp - "$exported"
id=$("$candidate" restore 1 0 | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
"$candidate" confirm "$id"
"$candidate" export 2
cmp /conf/config.xml /var/db/gaosense-candidates/candidate-2.xml
cmp /conf/config.xml "$fixture/etc/config.xml.sample"
echo "Verified offline XML edit, confirmation, private export and byte-exact restoration"

# All rc scripts below are fresh fixtures in an isolated FreeBSD guest.
operator=/usr/local/sbin/gaosense-service
test -x "$operator"
for service in monit suricata netflow flowd syslog-ng dnsmasq hostwatch kea flowd_aggregate; do
  program="/usr/local/etc/rc.d/$service"
  test ! -e "$program"
  test ! -L "$program"
  install -m 0755 "$root/test/freebsd/fixture_service.sh" "$program"
done
if "$operator" other start || "$operator" monit arbitrary; then exit 1; fi
"$operator" monit start
"$operator" monit reload
"$operator" monit restart
test "$(wc -l < /var/run/gaosense-test-events | tr -d ' ')" = 2
# Stand-ins for the OPNsense IANA/IEEE datasets and the two DNS tools.
# The installed release must have no dependency on PHP or Python.
(
  umask 022
  for p in /usr/local/sbin/dnsmasq /usr/local/sbin/unbound-control /usr/local/sbin/unbound-checkconf \
           /usr/local/share/GeoIP/alias.stats /usr/local/opnsense/contrib \
           /usr/local/opnsense/changelog /usr/local/etc/ssl/ext_sources \
           /usr/local/opnsense/service/templates/OPNsense/Syslog/local \
           /usr/local/opnsense/scripts/suricata/metadata/rules; do
    [ ! -e "$p" ] && [ ! -L "$p" ] || exit 1
  done
  for p in /usr/local/bin/rrdtool /usr/local/sbin/ntpq /tmp/pkg_upgrade.progress \
           /var/cache/opnsense-update /var/log/suricata; do
    [ ! -e "$p" ] && [ ! -L "$p" ] || exit 1
  done
  mkdir -p /var/cache/opnsense-update /var/log/suricata
  echo 'Installing private' >/var/cache/opnsense-update/.update.log
  printf '%s\n' '***GOT REQUEST TO private' '***DONE***' >/tmp/pkg_upgrade.progress
  sh test/freebsd/passive.sh --ephemeral-ci
  cat > /usr/local/bin/rrdtool <<'RRDTOOL'
#!/bin/sh
[ "$*" = 'fetch /var/db/rrd/gs13-traffic.rrd AVERAGE --start end-1h --end now' ] || exit 1
printf '%s\n' '  in out' '' '1700000000: 1.2000e+02 -nan'
RRDTOOL
  cat > /usr/local/sbin/ntpq <<'NTPQ'
#!/bin/sh
[ "$*" = '-pn' ] || exit 1
printf '%s\n' 'remote refid st t when poll reach delay offset jitter' '========================' '*192.0.2.3 10.2.0.1 2 u 1 64 377 1.2 2.1 0.23'
NTPQ
  chmod 0755 /usr/local/bin/rrdtool /usr/local/sbin/ntpq
  mkdir -p /var/db/rrd
  test ! -e /var/db/rrd/gs13-traffic.rrd
  echo fixture >/var/db/rrd/gs13-traffic.rrd
  mkdir -p /usr/local/share/GeoIP /usr/local/opnsense/contrib/iana /usr/local/opnsense/contrib/ieee
  echo '{"file_count":2,"address_count":30,"private":"omit"}' > /usr/local/share/GeoIP/alias.stats
  chmod 0644 /usr/local/opnsense/version/core
  mkdir -p /usr/local/opnsense/changelog /usr/local/etc/ssl/ext_sources \
           /usr/local/opnsense/service/templates/OPNsense/Syslog/local \
           /usr/local/opnsense/scripts/suricata/metadata/rules
  echo '[{"version":"26.7.2","series":"26.7","date":"2026-09-01"}]' > /usr/local/opnsense/changelog/index.json
  printf '%s' '<p>release</p>' > /usr/local/opnsense/changelog/26.7.2.htm
  printf '%s' 'release' > /usr/local/opnsense/changelog/26.7.2.txt
  mkdir /usr/local/opnsense/service/templates/OPNsense/Monit
  printf '%s\n' 'monitrc:/usr/local/etc/monitrc' 'rc.conf.d:/etc/rc.conf.d/monit' > /usr/local/opnsense/service/templates/OPNsense/Monit/+TARGETS
  echo 'filter f_local_filter { program("filterlog"); };' > /usr/local/opnsense/service/templates/OPNsense/Syslog/local/filter.conf
  certs=/usr/local/md
  test ! -e "$certs" && test ! -L "$certs" || exit 1
  mkdir -p "$certs/domains/lab"
  pem="$certs/domains/lab/pubcert.pem"
  awk '/^-----BEGIN CERTIFICATE-----/{copy=1} copy{print} /^-----END CERTIFICATE-----/{exit}' "$HEX_CACERTS_PATH" > "$pem"
  printf '%s\n' '[location]' 'base=/usr/local/md/domains' 'pattern=pubcert.pem' > /usr/local/etc/ssl/ext_sources/lab.conf
  cert_id=$(md5 -q "$pem")
  test "${#cert_id}" -eq 32
  /usr/local/sbin/gaosense-filter system.trust.ext_sources opnsense | grep -qF "$cert_id"
  rm "$pem"
  rmdir "$certs/domains/lab" "$certs/domains" "$certs"
  echo "Verified root-only external certificate compatibility ID"
  printf '%s\n' '[location]' 'base=/nonexistent' 'pattern=example' > /usr/local/etc/ssl/ext_sources/lab.conf
  echo '<ruleset><location url="https://example.invalid"/><files><file>lab.rules</file></files></ruleset>' > /usr/local/opnsense/scripts/suricata/metadata/rules/lab.xml
  echo 'MA-L,001122,"Example, Inc.",Example Street' > /usr/local/opnsense/contrib/ieee/oui.csv
  echo '3,Router' > /usr/local/opnsense/contrib/iana/dhcpv4-options.csv
  echo '23,DNS' > /usr/local/opnsense/contrib/iana/dhcpv6-parameters-2.csv
  cat > /usr/local/sbin/dnsmasq <<'OPTIONS'
#!/bin/sh
case "$*" in
  '--help dhcp') echo '    3 router' ;;
  '--help dhcp6') echo '    24 domain-search' ;;
  *) exit 1 ;;
esac
OPTIONS
  cat > /usr/local/sbin/unbound-control <<'CONTROL'
#!/bin/sh
[ "$#" = 3 ] && [ "$1" = -c ] && [ "$2" = /var/unbound/unbound.conf ] || exit 1
case "$3" in
  stats_noreset) echo 'total.num.queries=73' ;;
  dump_cache) echo 'private.example. 30 IN TXT private' ;;
  dump_infra) echo '192.0.2.1 private.example. ttl 10 rtt 4' ;;
  list_local_data) echo 'public.example. 60 IN TXT private' ;;
  list_local_zones) echo 'example.invalid. static' ;;
  list_insecure) echo 'example.invalid.' ;;
  *) exit 1 ;;
esac
CONTROL
  cat > /usr/local/sbin/unbound-checkconf <<'CHECK'
#!/bin/sh
test "$*" = /var/unbound/unbound.conf
CHECK
  chmod 0755 /usr/local/sbin/dnsmasq /usr/local/sbin/unbound-control /usr/local/sbin/unbound-checkconf
  /usr/local/sbin/gaosense-filter unbound.stats | grep -qF '"total.num.queries":"73"'
  if /usr/local/sbin/gaosense-filter unbound.stats reset; then exit 1; fi
  /usr/local/sbin/gaosense-filter firmware.changelog.current | grep -qF '"26.7.1"'
  /usr/local/sbin/gaosense-filter auth.list.groups > /dev/null
  exclude=/usr/local/opnsense/scripts/captiveportal/htdocs_default/exclude.list
  test ! -e "$exclude"
  echo 'private.txt' > "$exclude"
  configd_eval _gaosense '
    {:ok, {_, bytes}} = :zip.create(~c"portal.zip", [{~c"index.html", "changed"}, {~c"private.txt", "exclude"}], [:memory])
    IO.puts(Base.encode64(bytes))
  ' | /usr/local/sbin/gaosense-filter captiveportal.strip_template | grep -qF '"payload":"UEs'
  rm "$exclude"
  offline=/var/run/gaosense-offline
  test ! -e "$offline" && test ! -L "$offline" || exit 1
  printf '%s\n' '{"payload":"private","message":"private"}' |
    /usr/local/sbin/gaosense-filter cache-report interface.portprobe | grep -qF '"source":"operator"'
  test "$(stat -f '%u:%Lp' "$offline/interface.portprobe.json")" = 0:600
  if grep -q private "$offline/interface.portprobe.json"; then exit 1; fi
  /usr/local/sbin/gaosense-filter interface.portprobe | grep -qF '"response_bytes":7'
  if /usr/local/sbin/gaosense-filter interface.traceroute example.invalid; then exit 1; fi
  if /usr/local/sbin/gaosense-filter firmware.audit; then exit 1; fi
  printf '%s\n' '***GOT REQUEST TO AUDIT SECURITY***' '0 problem(s) in 0 installed package(s) found.' '***DONE***' > /tmp/pkg_upgrade.progress
  /usr/local/sbin/gaosense-filter firmware.audit | grep -qF '"problems":0'
  echo "Verified offline result import, redaction, audit footer and refusal of target arguments"
  /usr/local/sbin/gaosense-filter system.reboot | grep -qF '"preview":true'
  /usr/local/sbin/gaosense-filter system.reset_factory_defaults | grep -qF '"preview":true'
  if /usr/local/sbin/gaosense-filter publish traffic; then exit 1; fi
  if /usr/local/sbin/gaosense-filter system.halt apply; then exit 1; fi
  /usr/local/sbin/gaosense-filter dns.reload | grep -qF '"preview":true'
  /usr/local/sbin/gaosense-filter netflow.aggregate.repair | grep -qF '"databases":3'
  /usr/local/sbin/gaosense-filter interface.ping.start 22bdc2c9-195b-460a-8213-bee40b418802 | grep -qF '"configured":true'
  if /usr/local/sbin/gaosense-filter dns.reload apply; then exit 1; fi
  /usr/local/sbin/gaosense-filter health.flush gs13-traffic.rrd | grep -qF '"files":1'
  test -s /var/db/rrd/gs13-traffic.rrd
  /usr/local/sbin/gaosense-filter openssh.stop | grep -qF '"preview":true'
  if /usr/local/sbin/gaosense-service openssh stop; then exit 1; fi
  /usr/local/sbin/gaosense-filter interface.loopback.configure | grep -qF '"preview":true'
  if /usr/local/sbin/gaosense-filter interface.loopback.configure apply; then exit 1; fi
  cmp "$fixture/etc/config.xml.sample" /conf/config.xml
  /usr/local/sbin/gaosense-filter filter.list.legacy_rules | grep -qF '[]'
  /usr/local/sbin/gaosense-filter ids.install.rules | grep -qF '"overrides":1'
  /usr/local/sbin/gaosense-filter syslog.archive | grep -qF '"preserve":31'
  /usr/local/sbin/gaosense-filter netflow.flush | grep -qF '"files":3'
  /usr/local/sbin/gaosense-filter webgui.restart renew | grep -qF '"regenerate_certificate":true'
  /usr/local/sbin/gaosense-filter filter.sync | grep -qF '"preview":true'
  if /usr/local/sbin/gaosense-filter webgui.restart 301; then exit 1; fi
  cmp "$fixture/etc/config.xml.sample" /conf/config.xml
  if /usr/local/sbin/gaosense-filter publish ../pf; then exit 1; fi
  /usr/local/sbin/gaosense-filter publish policy | grep -qF '"published":3'
  /usr/local/sbin/gaosense-filter publish unbound | grep -qF '"published":7'
  if /usr/local/sbin/gaosense-filter publish capture; then exit 1; fi
  if /usr/local/sbin/gaosense-filter publish-dns ../bad; then exit 1; fi
  /usr/local/sbin/gaosense-filter publish membership | grep -qF '"published":1'
  /usr/local/sbin/gaosense-filter publish-capture 22bdc2c9-195b-460a-8213-bee40b418802 | grep -qF '"published":1'
  if /usr/local/sbin/gaosense-filter publish probe; then exit 1; fi
  printf '%s\n' '{"payload":"private","message":"private"}' |
    /usr/local/sbin/gaosense-filter publish-report interface.portprobe | grep -qF '"published":1'
  for group in policy unbound membership capture probe; do
    report=/var/run/gaosense-reports-$group.json
    test "$(stat -f '%u:%g:%Lp' "$report")" = "0:$gid:640"
    if grep -q private "$report"; then exit 1; fi
  done
)
configd_eval _gsconfigd '
  {:error, :eacces} = File.read("/conf/config.xml")
  {:ok, %{value: []}} = GaoSense.Configd.Executor.invoke(
    GaoSense.Configd.Import.destination(), "filter.list.legacy_rules", [])
'
configd_eval _gaosense "$(cat "$root/test/freebsd/actions.exs")"
# No privilege fallback when the underlying file becomes private.
chmod 0600 /var/db/kea/kea-leases4.csv
configd_eval _gaosense '
  {:error, :unavailable} = GaoSense.Configd.Client.invoke("kea.list.leases4")
'
"$importer"
configd_eval _gaosense '
  {:error, :unavailable} = GaoSense.Configd.Client.invoke("filter.list.legacy_rules")
  {:error, :unavailable} = GaoSense.Configd.Client.invoke("unbound.stats")
  {:error, :unavailable} = GaoSense.Configd.Client.invoke("auth.list.groups")
  {:error, :unavailable} = GaoSense.Configd.Client.invoke("interface.capture.view")
  {:error, :unavailable} = GaoSense.Configd.Client.invoke("interface.portprobe")
'
rm /usr/local/sbin/dnsmasq /usr/local/sbin/unbound-control /usr/local/sbin/unbound-checkconf /tmp/pkg_upgrade.json
rm /usr/local/bin/rrdtool /usr/local/sbin/ntpq /tmp/pkg_upgrade.progress
rm /var/cache/opnsense-update/.update.log /var/log/suricata/eve.json
rmdir /var/cache/opnsense-update /var/log/suricata
# Gather results from every independent probe even if a check fails.
failed=0
configd_eval _gaosense "$(cat "$root/test/freebsd/interface_checks.exs")" || failed=1
echo "Checking privileged BPF read"
/usr/local/sbin/gaosense-filter interface.show.bpf > /dev/null || failed=1
test "$(stat -f '%u:%g:%Lp' "$state/rc.dnsmasq.preview")" = "$cfg_uid:$gid:600"
"$operator" monit stop
test ! -e /var/run/gaosense-test-service.pid
# Exercise all other approved verbs using the expected rc.d file for
# each service. Never run production service scripts in this guest.
for pair in ids:suricata netflow:netflow netflow.collect:flowd hostwatch:hostwatch kea:kea dnsmasq:dnsmasq syslog:syslog-ng netflow.aggregate:flowd_aggregate; do
  "$operator" "${pair%:*}" start
  if [ "$pair" = syslog:syslog-ng ]; then "$operator" syslog reload; fi
  "$operator" "${pair%:*}" restart
  "$operator" "${pair%:*}" stop
  test ! -e /var/run/gaosense-test-service.pid
done
# Unbound has a daemon and controller instead of an rc.d entry.
for file in unbound unbound-checkconf unbound-control; do
  test ! -e "/usr/local/sbin/$file" && test ! -L "/usr/local/sbin/$file" || exit 1
done
test ! -e /usr/local/etc/rc.d/unbound
install -m 0755 "$root/test/freebsd/fixture_service.sh" /usr/local/etc/rc.d/unbound
cat > /usr/local/sbin/unbound-checkconf <<'CHECK'
#!/bin/sh
test "$*" = /var/unbound/unbound.conf
CHECK
cat > /usr/local/sbin/unbound <<'START'
#!/bin/sh
test "$*" = '-c /var/unbound/unbound.conf' || exit 1
exec /usr/local/etc/rc.d/unbound start
START
cat > /usr/local/sbin/unbound-control <<'CTL'
#!/bin/sh
case "$*" in
  '-c /var/unbound/unbound.conf status')
    if /usr/local/etc/rc.d/unbound status; then exit 0; fi
    echo 'unbound is stopped'
    exit 3 ;;
  '-c /var/unbound/unbound.conf stop') exec /usr/local/etc/rc.d/unbound stop ;;
  *) exit 1 ;;
esac
CTL
chmod 0755 /usr/local/sbin/unbound /usr/local/sbin/unbound-control /usr/local/sbin/unbound-checkconf
"$operator" unbound start
"$operator" unbound restart
"$operator" unbound stop
test ! -e /var/run/gaosense-test-service.pid
for program in monit suricata netflow flowd hostwatch kea dnsmasq syslog-ng flowd_aggregate unbound; do
  printf '%s\n' "$program" "$program"
done | cmp - /var/run/gaosense-test-events
sh test/freebsd/operator_services.sh --ephemeral-ci
echo "Verified 42 lifecycle actions on thirteen disposable service fixtures"

# Exercise the separate edit socket on the same fixtures. Do not expose
# credentials to argv, the service accounts' filesystem or the job log.
gateway=/usr/local/etc/rc.d/gaosense_gateway
change=/usr/local/etc/gaosense.operator
test ! -e "$change"
openssl rand -hex 32 > "$secret"
openssl rand -hex 32 > "$change"
chmod 0600 "$secret" "$change"
mkdir -p /etc/rc.conf.d
echo 'gaosense_gateway_web_edits="YES"' > /etc/rc.conf.d/gaosense_gateway
marker=/usr/local/etc/gaosense-reports.conf
[ ! -e "$marker" ] && [ ! -L "$marker" ] || exit 1
printf '%s\n' policy bpf > "$marker"
chmod 0600 "$marker"
chown root:wheel "$marker"
"$gateway" onestart
wait_count=0
until [ -S /var/run/gaosense-control/edit.sock ]; do
  wait_count=$((wait_count + 1))
  test "$wait_count" -lt 45
  sleep 1
done
configd_eval _gaosense '
  alias GaoSense.Configd.Client
  true = Enum.any?(1..60, fn _ ->
    case Client.invoke("interface.show.bpf") do
      {:ok, %{origin: "sampler", value: rows}} when is_list(rows) -> true
      _ ->
        Process.sleep(250)
        false
    end
  end)
'
extra=/var/run/gaosense-gateway/enable-service-web
test ! -e "$extra" && test ! -L "$extra" || exit 1
printf '%s\n' netflow.aggregate.start netflow.aggregate.stop syslog.start syslog.reload > "$extra"
chmod 0600 "$extra"
configd_eval _gaosense "$(cat "$root/test/freebsd/service_edits.exs")" < "$change"
rm "$extra"
"$operator" syslog stop
rm "$marker"
"$operator" kea start
"$operator" kea stop
/usr/local/sbin/gaosense-gateway audit | grep -qF '"action":"service.start"'
"$gateway" onestop
mv /var/run/gaosense-gateway /var/run/gaosense-gateway.completed-services
rm -f "$secret" "$change" /etc/rc.conf.d/gaosense_gateway
test ! -e /var/run/gaosense-test-service.pid
digest=$(sha256 -q "$snapshot")
printf '%s\n' '<opnsense><bad>' > /conf/config.xml
if "$importer"; then exit 1; fi
test "$digest" = "$(sha256 -q "$snapshot")"
install -m 0600 "$fixture/etc/config.xml.sample" /conf/config.xml
printf '%s\n' '[show.mbuf]' 'type:none' > "$confdir/actions_system.conf"
chmod 0644 "$confdir/actions_system.conf"
if "$importer"; then exit 1; fi
test "$digest" = "$(sha256 -q "$snapshot")"
rm "$confdir/actions_system.conf"
echo "Invalid XML and conflicting action overlays preserved the prior snapshot"
if /usr/local/etc/rc.d/gaosense_gateway enabled; then exit 1; fi
sh test/freebsd/filter_checks.sh --ephemeral-ci || failed=1
configd_eval _gaosense '
  alias GaoSense.Configd.Client
  {:ok, %{value: %{"enabled" => true}}} = Client.invoke("filter.diag.info")
  {:ok, %{value: %{"used" => 0}}} = Client.invoke("filter.diag.state_size")
  {:ok, %{value: %{"details" => %{"gs_diag" => 1}}}} = Client.invoke("filter.diag.table_size")
  {:ok, %{value: ["gs_diag"]}} = Client.invoke("filter.list.tables")
  {:ok, %{value: %{"items" => ["192.0.2.0/24"]}}} = Client.invoke("filter.list.table", ["gs_diag"])
  {:ok, %{value: %{"matches" => ["gs_diag"]}}} = Client.invoke("filter.find_table_references", ["192.0.2.1"])
  {:ok, %{value: %{"total" => 0}}} = Client.invoke("filter.list.states")
  {:ok, %{value: %{"details" => []}}} = Client.invoke("filter.diag.top")
  {:ok, %{value: %{"nodes" => _}}} = Client.invoke("filter.list.pfsync")
  {:ok, %{value: ["123456789abcdef0123456789abcdef0"]}} = Client.invoke("filter.list.rule_ids")
  {:ok, %{value: %{"123456789abcdef0123456789abcdef0" => %{"pf_rules" => 1}}}} =
    Client.invoke("filter.rule.stats")
' || failed=1
# Test the independent gateway watchdog while the other two services
# are repeatedly restarted. Each network change is confined to a VNET.
sh test/freebsd/gateway_checks.sh --ephemeral-ci &
gateway_job=$!
"$cfg_rc" onestop
if "$cfg_rc" onestatus; then exit 1; fi

echo 'invalid-mode-fixture' > "$secret"
chmod 644 "$secret"
if "$rc" onestart; then exit 1; fi
chmod 600 "$secret"
openssl rand -hex 32 > "$secret"
if "$rc" enabled; then exit 1; fi
printf 'user = "operator:%s"\n' "$(cat "$secret")" > /tmp/gs-curl
url=http://127.0.0.1:4080/
check_console() {
  expected='26.7.1_2'
  if [ "$1" = offline ]; then expected='Configd unavailable'; fi
  tries=0
  while [ "$tries" -lt 40 ]; do
    if curl -fs --max-time 3 --config /tmp/gs-curl "$url" > /tmp/gs-page &&
        grep -Fq "$expected" /tmp/gs-page; then break; fi
    sleep 1
    tries=$((tries + 1))
  done
  "$rc" onestatus
  test "$tries" -lt 40
  echo "Verifying console mode $1"
  test "$(ps -p "$(cat /var/run/gaosense-child.pid)" -o uid= | tr -d ' ')" = "$web_uid"
  test "$(stat -f '%u:%g:%Lp' /var/run/gaosense)" = "$web_uid:$gid:700"
  test "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' "$url")" = 401
  if [ "$1" = offline ]; then
    if grep -Fq '26.7.1_2' /tmp/gs-page; then exit 1; fi
    echo "Fresh web process reports daemon outage without falling back to local reads"
    return 0
  fi
  if [ "$1" = delegated ]; then grep -Fq 'GaoSense.Configd' /tmp/gs-page; fi
  grep -q 'Network interfaces' /tmp/gs-page
  grep -q 'lo0' /tmp/gs-page
  grep -q '127.0.0.1' /tmp/gs-page
  if grep -Eq 'Restart ntpd|Demo data|OPNsense API' /tmp/gs-page; then exit 1; fi
  curl -fsS --max-time 3 "${url}design/app.css" -o /dev/null
  echo "Authenticated on-box console and real loopback interface verified"
}

# Keep the direct, daemon-free path covered, including restart.
"$rc" onestart
check_console direct
"$rc" onestop
if "$rc" onestatus || curl -s --max-time 3 -o /dev/null "$url"; then exit 1; fi
"$rc" onestart
check_console direct
"$rc" onestop

mkdir -p /etc/rc.conf.d
echo 'gaosense_use_configd="YES"' > /etc/rc.conf.d/gaosense
"$cfg_rc" onestart
check_configd
"$rc" onestart
check_console delegated
"$cfg_rc" onestop
"$rc" onestatus
"$rc" onestop
"$rc" onestart
check_console offline
"$cfg_rc" onestart
check_configd
"$rc" onestop
"$cfg_rc" onestatus
"$rc" onestart
check_console delegated

# Verify two native netstat actions, settings contention, and crash recovery.
configd_eval _gaosense '
  alias GaoSense.Configd.Client
  {:ok, sample} = Client.snapshot()
  true = Enum.any?(sample.traffic, fn row -> row.name == "lo0" and row.rx >= 0 and row.tx >= 0 end)
  %{used: used, cached: cached, total: total} = sample.mbuf
  true = used + cached == total
  IO.puts("Native interface and mbuf counters verified")
  {:ok, %{interval: 30, revision: 0}} = Client.status()
  {:ok, trial} = Client.stage(0, 5)
  {:ok, %{interval: 5, pending: true}} = Client.status()
  {:error, :busy} = Client.stage(0, 15)
  :ok = Client.cancel(trial)
  {:ok, %{interval: 30, pending: false}} = Client.status()
  {:ok, next} = Client.stage(0, 10)
  :ok = Client.confirm(next)
  {:error, :stale_revision} = Client.stage(0, 5)
  {:ok, ticket} = Client.stage(1, %{interval: 15, counters: false})
  {:ok, %{traffic: nil, mbuf: nil}} = Client.snapshot()
  {:error, :unavailable} = Client.invoke("interface.list.stats")
  :ok = Client.confirm(ticket)
  {:ok, [%{revision: 2}, %{revision: 1}, %{revision: 0}]} = Client.history()
  {:ok, restore} = Client.restore(2, 1)
  :ok = Client.confirm(restore)
  {:ok, _pending} = Client.restore(3, 0)
'
"$cfg_rc" onestop
"$cfg_rc" onestart
check_configd
configd_eval _gaosense '
  {:ok, %{interval: 10, confirmed: 10, counters: true, pending: false, revision: 3}} = GaoSense.Configd.Client.status()
  IO.puts("Confirmed settings survived restart and unconfirmed changes were rolled back")
'
check_console delegated
wait "$gateway_job" || failed=1
test "$failed" -eq 0
pkg delete -y os-gaosense
test ! -e /var/run/gaosense-offline/interface.portprobe.json
for report in pf policy unbound gateways bpf ipsec pools spd tunnels wireguard openvpn monit monitor netflow shaper syslog zfs states fingerprints internal tables activity events queries traffic capture dns dnsbl membership feed ha probe trace; do
  test ! -e "/var/run/gaosense-reports-$report.json"
done
test ! -e /usr/local/sbin/gaosense-gateway
test ! -e /usr/local/etc/rc.d/gaosense_gateway
test ! -e /usr/local/etc/rc.d/gaosense_kea6
test ! -e /usr/local/etc/rc.d/gaosense_radvd
test ! -e /usr/local/libexec/gaosense-ipv6
test ! -e /usr/local/sbin/gaosense-pf
test ! -e /usr/local/sbin/gaosense-template
test ! -e /usr/local/sbin/gaosense-filter
test ! -f "$rc"
test ! -f "$cfg_rc"
test ! -f "$importer"
test ! -f "$operator"
test ! -f "$candidate"
test -f "$snapshot"
test ! -e /var/run/gaosense.pid
test ! -e /var/run/gaosense-child.pid
test ! -e /var/run/gaosense-configd.pid
test ! -e /var/run/gaosense-configd-child.pid
test -f "$state/settings"
test -f "$secret"
if curl -s --max-time 3 -o /dev/null "$url"; then exit 1; fi
trap - EXIT
echo "FreeBSD package lifecycle passed"

# Only export the exact package that passed, never runtime state or credentials.
umask 022
mkdir "$root/dist"
cp "$1" "$root/dist/"
(cd "$root/dist" && sha256 -r os-gaosense-*.pkg > SHA256 && cat SHA256)
