#!/usr/bin/env bash
# tunsim.sh (copy of the orchestrator in ~/.vaslid-test; vt = SSH helper to the test hosts) — Iran-like SIMULATION of the relay->CA path for the tunnel engines
# (test env only). Impairs only relay<->CA public addresses (management SSH to
# the CA goes through the panel host). Always clears on exit.
cd ~/.vaslid-test
RELAY=91.107.159.63 CA=18.145.66.11
v() { for i in 1 2 3 4; do ./vt "$@" && return 0; sleep 5; done; return 1; }  # the Mac's uplink drops SSH now and then
trap './vt relay "/root/impair.sh clear" >/dev/null; ./vt ca "sudo /root/impair.sh clear" >/dev/null; echo cleared' EXIT
sel() { case $1 in wireguard) echo "10443 50.18.100.223";; wg-reality) echo "20014 13.56.44.151";; wg-hysteria2) echo "20009 13.56.219.193";; esac; }
for prof in ${PROFILES:-base lossy heavy udpblock wgdpi}; do
  if [ "$prof" != base ]; then
    v relay "/root/impair.sh apply $prof $CA"
    case $prof in lossy|heavy|wgdpi) v ca "sudo /root/impair.sh apply $prof $RELAY";; esac
  fi
  case $prof in wgdpi) sleep 200;; udpblock) sleep 30;; *) sleep 5;; esac
  for e in wireguard wg-reality wg-hysteria2; do
    printf '%-9s %-13s ' "$prof" "$e"; set -- $(sel $e); v panel "bash /root/vt/speed1.sh app1 tun.vaslid.com $1 $2" 2>&1 | tail -1
  done
  v relay "/root/impair.sh clear" >/dev/null; v ca "sudo /root/impair.sh clear" >/dev/null
  sleep 40   # tunnels recover before the next profile
done
