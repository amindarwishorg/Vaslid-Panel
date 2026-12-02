#!/usr/bin/env bash
# xff_case.sh CASE SUB SECRET : run one XFF case, print the addresses the node reported for u_vip's vless sessions
pkill -f 'xray run -c xff-c.json'; pkill -f xffproxy; t0=$(date +%s)
(timeout 30 bash /opt/vaslid-test/xff_test.sh "$1" "$2" "$3" >/dev/null 2>&1 &)
sleep 28
ips=$(sqlite3 /var/lib/vaslid/vaslid.db "select group_concat(distinct remote_ip) from conn_sessions where user_id=2 and node_id=1 and protocol='vless' and last_seen>=$t0")
echo "case $1: node reported u_vip's vless session from: ${ips:-none}"
