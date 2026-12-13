#!/usr/bin/env bash
# ipsecmatrix.sh USER "ID SERVER MODE" ... : every IPsec endpoint of a user
# through tunipsec.sh (kernel IPsec client in netns vtc, NAT'ed like a mobile
# network; never over the management SSH path). MODE is ikev2, xauth or l2tp;
# SERVER is the address on the user's subscription page. Covers the endpoints
# the app endpoint harness (android/engine/cmd/epmatrix) cannot run.
#   ./ipsecmatrix.sh app1 "14 node.example.com ikev2" "15 node.example.com xauth"
set -u
U=$1; shift
cd "$(dirname "$0")"
for e in "$@"; do
  set -- $e
  echo "### $1 $3 $2"
  timeout 150 ./tunipsec.sh "$U" "$2" "$3" 2>&1 | grep -vE '^\s*$'
  ip netns del vtc 2>/dev/null
done
echo DONE
