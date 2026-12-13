# usage2.py UID : the panel's charge for one user, per node and protocol (read-only DB access)
import sqlite3, json, sys
uid = int(sys.argv[1])
c = sqlite3.connect("file:/var/lib/vaslid/vaslid.db?mode=ro", uri=True)
rows = {f"{n}/{p}": [u, d] for n, p, u, d in c.execute(
    "select node_id, protocol, sum(up), sum(down) from usage_daily where user_id=? group by 1,2", (uid,))}
u = c.execute("select used_bytes, status, data_limit from users where id=?", (uid,)).fetchone()
json.dump({"rows": rows, "used": u[0], "status": u[1], "limit": u[2]}, sys.stdout)
print()
