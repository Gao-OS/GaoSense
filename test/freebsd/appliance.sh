#!/bin/sh
# Only run in a disposable, stock FreeBSD CI guest. Never run on a firewall.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "${1:-}" = --ephemeral-ci ] &&
  [ "$(sysctl -n kern.vm_guest)" != none ] && [ "$(id -u)" = 0 ] &&
  [ ! -e /usr/local/opnsense ] && [ ! -e /usr/local/etc/gaosense.password ] &&
  [ ! -e /usr/local/libexec/gaosense ] || exit 64

export LANG=C.UTF-8 LC_ALL=C.UTF-8 MIX_ENV=prod
export HEX_CACERTS_PATH=/usr/local/share/certs/ca-root-nss.crt
export ASSUME_ALWAYS_YES=yes
root=$(pwd)
plugin="$root/plugin-builder/sysutils/gaosense"
release="$root/console/_build/prod/rel/gao_sense_web"
test -f "$plugin/Makefile"
test ! -e "$root/console/_build"
freebsd-version -ku
pkg install -y erlang elixir ca_root_nss curl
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
  cd "$plugin"
  make check
  make GAOSENSE_RELEASE="$release" package
)
set -- "$plugin"/work/pkg/os-gaosense-*.pkg
test "$#" -eq 1
test -s "$1"
pkg info -l -F "$1" > /tmp/gaosense-files
grep '/libexec/gaosense/erts-.*bin/beam.smp' /tmp/gaosense-files
grep '/etc/rc.d/gaosense$' /tmp/gaosense-files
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
runtime=/usr/local/libexec/gaosense
for binary in "$runtime"/erts-*/bin/beam.smp "$runtime"/lib/crypto-*/priv/lib/crypto.so; do
  ldd "$binary" > /tmp/gs-libraries
  cat /tmp/gs-libraries
  if grep -q 'not found' /tmp/gs-libraries; then exit 1; fi
done
sysctl security.bsd.see_other_uids=0 security.bsd.see_other_gids=0
rc=/usr/local/etc/rc.d/gaosense
secret=/usr/local/etc/gaosense.password
test -x "$rc"
test ! -f "$secret"
if "$rc" onestatus || "$rc" onestart; then exit 1; fi
trap 'tail -n 45 /var/log/messages || true' EXIT
umask 077
echo 'invalid-mode-fixture' > "$secret"
chmod 644 "$secret"
if "$rc" onestart; then exit 1; fi
chmod 600 "$secret"
openssl rand -hex 32 > "$secret"
if "$rc" enabled; then exit 1; fi
printf 'user = "operator:%s"\n' "$(cat "$secret")" > /tmp/gs-curl
url=http://127.0.0.1:4080/
check_console() {
  tries=0
  while [ "$tries" -lt 30 ]; do
    if curl -fs --max-time 3 --config /tmp/gs-curl "$url" > /tmp/gs-page &&
        grep -q '26.7.1_2' /tmp/gs-page; then break; fi
    sleep 1
    tries=$((tries + 1))
  done
  "$rc" onestatus
  echo "Verifying the effective UID, authentication and native reads"
  test "$(ps -p "$(cat /var/run/gaosense-child.pid)" -o uid= | tr -d ' ')" = "$(id -u _gaosense)"
  test "$(curl -sS -o /dev/null -w '%{http_code}' "$url")" = 401
  grep -q '26.7.1_2' /tmp/gs-page
  grep -q 'Network interfaces' /tmp/gs-page
  grep -q 'lo0' /tmp/gs-page
  grep -q '127.0.0.1' /tmp/gs-page
  if grep -Eq 'Restart ntpd|Demo data|OPNsense API' /tmp/gs-page; then exit 1; fi
  curl -fsS "${url}design/app.css" -o /dev/null
  echo "Authenticated on-box console and real loopback interface verified"
}
"$rc" onestart
check_console
"$rc" onestop
if "$rc" onestatus || curl -s --max-time 3 -o /dev/null "$url"; then exit 1; fi
"$rc" onestart
check_console
pkg delete -y os-gaosense
test ! -f "$rc"
test ! -e /var/run/gaosense.pid
test -f "$secret"
if curl -s --max-time 3 -o /dev/null "$url"; then exit 1; fi
trap - EXIT
echo "FreeBSD package lifecycle passed"

# Only export the exact package that passed, never runtime state or credentials.
umask 022
mkdir "$root/dist"
cp "$1" "$root/dist/"
(cd "$root/dist" && sha256 -r *.pkg > SHA256 && cat SHA256)
