#!/usr/bin/env bash
# Starts a fresh, isolated appliance. Never target an existing VM or device.
set -euo pipefail
[[ $# -ge 1 && $# -le 2 && $1 == --ephemeral-ci && $EUID != 0 ]] || exit 64
scenario=${2:-persistence}
[[ $scenario == persistence || $scenario == wan ]] || exit 64
cd "$(dirname "$0")/../.."
set -- dist/os-gaosense-*.pkg
[[ $# == 1 && -f $1 && -s dist/SHA256 ]] || exit 64
package=$1
expected=$(awk -v name="${package##*/}" 'NF == 2 && $2 == name {print $1}' dist/SHA256)
[[ $expected =~ ^[a-f0-9]{64}$ && $(sha256sum "$package" | cut -d' ' -f1) == "$expected" ]]

umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/media"
cp "$package" "$work/media/gaosense.pkg"
cp test/opnsense/{guest.sh,wan.sh,edit.py,policy.json} "$work/media/"
printf '%s\n' "$expected" > "$work/media/digest"
genisoimage -quiet -R -V GSLAB -o "$work/trial.iso" "$work/media"

# Both the OPNsense changelog and the release manifest pin this digest.
name=OPNsense-26.7-nano-amd64.img.bz2
digest=28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d
if [[ -n ${GAOSENSE_NANO_BZ2:-} ]]; then
    cp -- "$GAOSENSE_NANO_BZ2" "$work/$name"
else
    for mirror in https://pkg.opnsense.org https://hina.lysator.liu.se/pub/opnsense \
                  https://mirrors.telepoint.bg/opnsense; do
        echo "Fetching $name from $mirror"
        if curl --proto '=https' --proto-redir '=https' --fail --location --silent \
            --show-error --connect-timeout 12 --max-time 180 --max-filesize 550000000 \
            "$mirror/releases/26.7/$name" -o "$work/$name"; then
            break
        fi
    done
fi
(
    cd "$work"
    printf '%s  %s\n' "$digest" "$name" | sha256sum --check -
    bzip2 -dc "$name" > system.raw
    truncate -s 7G system.raw
)
/usr/bin/python3 test/opnsense/serial.py "$work" "$scenario"
