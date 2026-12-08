#!/bin/sh
# Install or update this host's SIEM agents from a rendered bundle
# (siem/render.py's agents/<host>/): Filebeat, Packetbeat and Auditbeat at
# ELASTIC_VERSION, their configs, and the firewall log table. Run as root:
#   sudo sh install.sh BUNDLE_DIR
# Idempotent: a Beat already at the version is only reconfigured; a Beat whose
# config is unchanged and is running is left alone.
set -eu

B=${1:?usage: install.sh BUNDLE_DIR}
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "install.sh: run as root" >&2; exit 1; }
. "$B/host.env"
ARCH=$(dpkg --print-architecture)
say() { echo "agent[$SIEM_HOST]: $*"; }

# auditd and auditbeat both want the kernel's audit stream.
if systemctl is-active --quiet auditd 2>/dev/null; then
  say "auditd is running: auditbeat needs the audit socket; stopping auditd"
  systemctl disable --now auditd
fi

need_pkgs=
command -v nft >/dev/null || need_pkgs="$need_pkgs nftables"
command -v curl >/dev/null || need_pkgs="$need_pkgs curl"
if [ -n "$need_pkgs" ]; then
  say "installing$need_pkgs"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q $need_pkgs >/dev/null
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

for beat in filebeat packetbeat auditbeat; do
  have=$(dpkg-query -W -f='${Version}' "$beat" 2>/dev/null || true)
  if [ "$have" != "$ELASTIC_VERSION" ]; then
    deb="$beat-$ELASTIC_VERSION-$ARCH.deb"
    url="https://artifacts.elastic.co/downloads/beats/$beat/$deb"
    say "$beat ${have:-not installed} -> $ELASTIC_VERSION"
    curl -fsSL -o "$TMP/$deb" "$url"
    curl -fsSL -o "$TMP/$deb.sha512" "$url.sha512"
    (cd "$TMP" && sha512sum -c "$deb.sha512" >/dev/null) || { say "$deb: checksum mismatch"; exit 1; }
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades "$TMP/$deb" >/dev/null
  fi
  conf="/etc/$beat/$beat.yml"
  changed=1
  if [ -f "$conf" ] && cmp -s "$B/$beat.yml" "$conf"; then changed=0; fi
  install -m 600 -o root -g root "$B/$beat.yml" "$conf"
  "$beat" test config -c "$conf" --path.config "/etc/$beat" >/dev/null || { say "$beat: config rejected"; "$beat" test config -c "$conf" --path.config "/etc/$beat"; exit 1; }
  systemctl enable --quiet "$beat"
  if [ "$changed" = 1 ] || ! systemctl is-active --quiet "$beat"; then
    systemctl reset-failed "$beat" 2>/dev/null || true
    systemctl restart "$beat"
    say "$beat restarted"
  else
    say "$beat unchanged"
  fi
done

install -d -m 755 /etc/siem
install -m 644 "$HERE/siem-fw.nft" /etc/siem/siem-fw.nft
install -m 644 "$HERE/siem-fw.service" /etc/systemd/system/siem-fw.service
systemctl daemon-reload
systemctl enable --quiet siem-fw
systemctl restart siem-fw
say "firewall log table loaded"

sleep 10
for beat in filebeat packetbeat auditbeat; do
  systemctl is-active --quiet "$beat" || { say "$beat is not running:"; journalctl -u "$beat" -n 20 --no-pager; exit 1; }
done
say "ok: filebeat packetbeat auditbeat siem-fw at $ELASTIC_VERSION"
