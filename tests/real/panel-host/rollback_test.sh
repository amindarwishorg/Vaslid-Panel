#!/bin/bash
# Forced failure: health checks to 127.0.0.1:443 are rejected during the update.
echo "before: $(vaslid-panel version)"
U0=$(python3 -I -c "import sqlite3;print(sqlite3.connect(\"file:/var/lib/vaslid/vaslid.db?mode=ro\",uri=True).execute(\"select count(*), sum(used_bytes) from users\").fetchone())")
iptables -I OUTPUT -o lo -p tcp -d 127.0.0.1 --dport 443 -j REJECT
bash /root/vaslid-up2.sh 2>&1 | grep -E "Vaslid|rolled|roll" | tail -6
echo "update exit=${PIPESTATUS[0]}"
iptables -D OUTPUT -o lo -p tcp -d 127.0.0.1 --dport 443 -j REJECT
sleep 3; systemctl restart vaslid-panel; sleep 4
echo "after: $(vaslid-panel version) active=$(systemctl is-active vaslid-panel)"
U1=$(python3 -I -c "import sqlite3;print(sqlite3.connect(\"file:/var/lib/vaslid/vaslid.db?mode=ro\",uri=True).execute(\"select count(*), sum(used_bytes) from users\").fetchone())")
echo "users before=$U0 after=$U1"
curl -s https://p.vaslid.com/api/health; echo; echo DONE
