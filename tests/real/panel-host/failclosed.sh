#!/bin/bash
# Fail-closed with a full disk on node n4 (run on the panel host):
#   1. baseline: tuser3 over IKEv2, XAuth, L2TP, PPTP on n4 (must pass)
#   2. fill n4's disk (via the caller), disable tuser3 in the panel: the node
#      cannot rewrite its credential files (swanctl, chap-secrets)
#   3. tuser3 over the four protocols again: every login must fail
# The caller fills and frees the disk; this script only does the client side.
# usage: failclosed.sh baseline|disable|enable|try
T=/root/vaslid-tests; V=/root/.vt/vapi.py; U=3
case $1 in
baseline|try) cd $T && U=3 MB=3 timeout 600 ./rc_matrix.sh n4 ikev2 ipsec l2tp pptp 2>&1 | grep -v "connect:" ;;
disable) $V POST /api/users/$U/status '{"status":"disabled"}' >/dev/null; echo "tuser3: $($V GET /api/users/$U | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('user',d)['status'])")" ;;
enable) $V POST /api/users/$U/status '{"status":"active"}' >/dev/null; echo "tuser3: $($V GET /api/users/$U | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('user',d)['status'])")" ;;
esac
