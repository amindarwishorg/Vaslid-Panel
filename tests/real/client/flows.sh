# flows.sh — sourced by tunwg.sh / tunipsec.sh / xflows.sh.
# run_flows "<exec prefix>" N OBS : N parallel 4 MB downloads and N parallel 1 MB uploads
# (upload counted by the receiver, vt-echo /sink) at the same time; one summary line.
# CURLX: extra curl arguments (e.g. a SOCKS proxy).
run_flows() {
  local X=$1 N=$2 OBS=$3 d i pids=(); d=$(mktemp -d)
  head -c 1000000 /dev/urandom > $d/up.bin
  local t0; t0=$(date +%s.%N)
  for i in $(seq 1 "$N"); do
    $X curl -4 -s ${CURLX:-} --max-time 90 -o /dev/null -w '%{size_download}\n' "http://$OBS:18080/bytes?n=4000000" > $d/d$i 2>/dev/null & pids+=($!)
    $X curl -4 -s ${CURLX:-} --max-time 90 -o - --data-binary @$d/up.bin "http://$OBS:18080/sink" > $d/u$i 2>/dev/null & pids+=($!)
  done
  wait "${pids[@]}"  # only the flows: the caller may run its own background client (xflows.sh)
  python3 -I - "$d" "$N" "$t0" "$(date +%s.%N)" <<'PY'
import sys
d,n,t0,t1=sys.argv[1],int(sys.argv[2]),float(sys.argv[3]),float(sys.argv[4])
def val(f):
    try: return int(open(f).read().split()[0])
    except Exception: return 0
dn=[val(f"{d}/d{i}") for i in range(1,n+1)]; up=[val(f"{d}/u{i}") for i in range(1,n+1)]
el=t1-t0
print("flows %d: downloads %d/%d complete, uploads %d/%d complete (receiver), %.1f s, %.1f Mbit/s total" % (
    n, sum(v==4000000 for v in dn), n, sum(v==1000000 for v in up), n, el, (sum(dn)+sum(up))*8/el/1e6))
PY
  rm -rf $d
}
