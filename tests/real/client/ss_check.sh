#!/bin/bash
# SS-2022: normal user config vs. a config with the server key alone.
T=/root/vt; X=$T/bin/xray; cd $T/xray
python3 - <<"PY"
import json
c=json.load(open("m4.json")); s=c["outbounds"][0]["settings"]["servers"][0]
srv=s["password"].split(":")[0]; s2=dict(s); s2["password"]=srv
k=json.loads(json.dumps(c)); k["outbounds"][0]["settings"]["servers"][0]=s2; k["inbounds"][0]["port"]=14104
json.dump(k,open("m4key.json","w"))
PY
chmod 600 m4key.json
for cfg in "m4.json 14004 user-link" "m4key.json 14104 server-key-only"; do set -- $cfg
  $X run -c $1 >/dev/null 2>&1 & P=$!; sleep 1.5
  echo "$3: $(curl -4 -s --max-time 8 -x socks5h://127.0.0.1:$2 https://icanhazip.com || echo REFUSED)"; kill $P; done
