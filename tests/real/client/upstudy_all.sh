#!/usr/bin/env bash
# upstudy_all.sh OUT COND... : run upstudy.sh for each COND x {cubic,bbr} sequentially, detached from SSH.
# Subscription URL in /root/.upstudy-sub (600). flock: never two studies at once (fixed proxy port, shared qdiscs).
exec 9>/run/vt-upstudy.lock; flock -n 9 || { echo "another study is running" >&2; exit 1; }
OUT=$1; shift
F='m-vless-tcp-reality$ m-vless-ws-tls$ m-vless-grpc-reality$ m-trojan-tcp-tls$ m-ss-2022-blake3-aes-128-gcm$ hy-fresh$ wg-fresh$'
for cond in "$@"; do for cc in cubic bbr; do
  echo "# $(date -u +%FT%TZ) start $cond $cc" >> "$OUT"
  bash /opt/vaslid-test/upstudy.sh "$cond" "$cc" $F < /root/.upstudy-sub 2>&1 | grep -v -E '^$|https?://' >> "$OUT"
done; done
echo "# $(date -u +%FT%TZ) done" >> "$OUT"
