import sqlite3, json, sys
c = sqlite3.connect("file:/var/lib/vaslid/vaslid.db?mode=ro", uri=True)
rows = {p: [u, d] for p, u, d in c.execute("select protocol, sum(up), sum(down) from usage_daily where user_id=1 and node_id=1 group by 1")}
u = c.execute("select used_bytes, status from users where id=1").fetchone()
json.dump({"rows": rows, "used": u[0], "status": u[1]}, sys.stdout)
