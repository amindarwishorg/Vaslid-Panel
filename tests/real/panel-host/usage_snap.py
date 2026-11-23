import sqlite3, json, sys
c = sqlite3.connect("file:/var/lib/vaslid/vaslid.db?mode=ro", uri=True)
rows = {f"{n}/{p}": [u, d] for n, p, u, d in c.execute("select node_id, protocol, sum(up), sum(down) from usage_daily where user_id=2 group by 1,2")}
nodes = {str(n): [u, d] for n, u, d in c.execute("select node_id, sum(up), sum(down) from node_usage_daily group by 1")}
used = c.execute("select used_bytes from users where id=2").fetchone()[0]
json.dump({"rows": rows, "used": used, "nodes": nodes}, sys.stdout)
