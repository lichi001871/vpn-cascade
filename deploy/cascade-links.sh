#!/usr/bin/env bash
# Entry node: bring kernel AmneziaWG links to exits in line with links.json (written by the panel).
# Idempotent: creates/updates cxN interfaces, their routing tables and ip rules, removes stale ones.
#   cascade-links [/etc/cascade/links.json]
set -euo pipefail
J=${1:-/etc/cascade/links.json}
links='[]'
[ -s "$J" ] && links=$(cat "$J")
n=$(jq length <<<"$links")

want_if=$(jq -r '.[].iface' <<<"$links")
want_pref=$(jq -r '.[] | .pref_mark, .pref_src' <<<"$links")

# stale interfaces and rules first (a deleted exit must stop receiving traffic)
for ifc in $(ip -o link show type amneziawg 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1); do
  case "$ifc" in
    cx[0-9]*) grep -qx "$ifc" <<<"$want_if" || ip link del dev "$ifc" ;;
  esac
done
for p in $(ip -4 rule show | awk -F: '$1>=1000 && $1<5000 {print $1}' | sort -u); do
  grep -qx "$p" <<<"$want_pref" || while ip -4 rule del pref "$p" 2>/dev/null; do :; done
done

[ "$n" -gt 0 ] || exit 0
modprobe amneziawg

rule() {  # rule PREF <selector...> : replace the rule with this priority
  local pref=$1; shift
  while ip -4 rule del pref "$pref" 2>/dev/null; do :; done
  ip -4 rule add pref "$pref" "$@"
}

for i in $(seq 0 $((n - 1))); do
  l=$(jq -c ".[$i]" <<<"$links")
  g() { jq -r ".$1" <<<"$l"; }
  ifc=$(g iface)
  ip link show dev "$ifc" >/dev/null 2>&1 || ip link add dev "$ifc" type amneziawg
  awg setconf "$ifc" <(g conf)
  lp=$(jq -r '.listen_port // empty' <<<"$l")  # a router dials in: let its UDP port through ufw if ufw is on
  if [ -n "$lp" ] && command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$lp/udp" comment "cascade router exit" >/dev/null
  fi
  # the address may change (a ready server's key replaced): drop any other address first
  addr=$(g address)
  for old in $(ip -4 -o address show dev "$ifc" | awk '{print $4}'); do
    [ "$old" = "$addr" ] || ip address del "$old" dev "$ifc"
  done
  ip address replace "$addr" dev "$ifc"
  ip link set dev "$ifc" mtu "$(g mtu)" up
  sysctl -qw "net.ipv4.conf.$ifc.rp_filter=2"
  ip -4 route replace default dev "$ifc" table "$(g table)"
  rule "$(g pref_mark)" fwmark "$(g mark)" lookup "$(g table)"
  rule "$(g pref_src)" from "$(g src)" lookup "$(g table)"
done
